import base64
import datetime as dt
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'modules'),str(Path(__file__).resolve().parents[1])]
import auditor_common as common
import approval_engine as approvals
import approval_gateway
import deployment_engine as deploy
import effectiveness_monitor as effectiveness
import zabbix_metrics
import ai_worker as worker
import ai_reviewer
import candidate_generator

class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()

class ApprovalTests(Fixture):
    def setUp(self):
        super().setUp()
        self.cid='decoder-fixture001';self.manifest={'id':self.cid,'changes':[]}
        self.report={'status':'TESTED_PENDING_HUMAN_REVIEW','finished':common.now(),'rollback_verified':True}
        self.cfg={'chat_id':123,'approver_ids':[123],'bot_uid':42}
        self.check=patch.object(approvals,'checked_candidate',return_value=(self.base,self.manifest,self.report));self.check.start()
        approvals.offer(self.cid,self.base,send=lambda method,data:{'message_id':42},configured=self.cfg)
        with approvals.connect(self.base) as db:self.nonce=db.execute('SELECT nonce FROM approvals').fetchone()[0]
    def tearDown(self):self.check.stop();super().tearDown()
    def update(self,actor=123,chat=123,message=42,action='a'):
        return {'callback_query':{'id':'callback-fixture1','from':{'id':actor},'data':'wa:'+action+':'+self.nonce,'message':{'message_id':message,'chat':{'id':chat}}}}
    def test_exact_version_single_use_and_consumption(self):
        result=approvals.handle_update(self.update(),self.base,self.cfg);self.assertEqual(result['status'],'APPROVED')
        with self.assertRaises(ValueError):approvals.handle_update(self.update(),self.base,self.cfg)
        approvals.consume(self.cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),self.base)
        with self.assertRaises(ValueError):approvals.consume(self.cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),self.base)
    def test_wrong_actor_chat_message_and_expiry(self):
        for update in [self.update(actor=999),self.update(chat=999),self.update(message=999)]:
            with self.assertRaises(ValueError):approvals.handle_update(update,self.base,self.cfg)
        with approvals.connect(self.base) as db:db.execute('UPDATE approvals SET expires=?',(time.time()-1,))
        with self.assertRaises(ValueError):approvals.handle_update(self.update(),self.base,self.cfg)
    def test_version_change_invalidates_decision(self):
        self.manifest['changes'].append({'tampered':True})
        with self.assertRaises(ValueError):approvals.handle_update(self.update(),self.base,self.cfg)
    def test_rejection_does_not_authorize_deployment(self):
        self.assertEqual(approvals.handle_update(self.update(action='r'),self.base,self.cfg)['status'],'REJECTED')
        with self.assertRaises(ValueError):approvals.consume(self.cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),self.base)
        def forbidden(*args):raise AssertionError('Rejected version must not be reoffered')
        self.assertEqual(approvals.offer(self.cid,self.base,send=forbidden,configured=self.cfg)['status'],'REJECTED')
    def test_duplicate_offer_does_not_send_again(self):
        def unexpected(*args):raise AssertionError('unexpected send')
        self.assertTrue(approvals.offer(self.cid,self.base,send=unexpected,configured=self.cfg)['already_offered'])
    def test_gateway_rejects_untrusted_peer_before_read(self):
        with self.assertRaises(ValueError):approval_gateway.handle(None,999,self.cfg)
    def test_repeated_click_reports_saved_decision_without_changing_it(self):
        approvals.handle_update(self.update(),self.base,self.cfg)
        with approvals.connect(self.base) as db:
            before=dict(db.execute('SELECT * FROM approvals').fetchone());count=db.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
        # Even a different button on the same already-decided message cannot change the decision.
        with self.assertRaises(approvals.DecisionAlreadyRecorded) as caught:
            approvals.handle_update(self.update(action='r'),self.base,self.cfg)
        response=approval_gateway.error_response(caught.exception)
        self.assertEqual(response['decision_status'],'APPROVED');self.assertTrue(response['already_recorded'])
        self.assertIn('Zgoda jest już zapisana',response['status'])
        with approvals.connect(self.base) as db:
            self.assertEqual(dict(db.execute('SELECT * FROM approvals').fetchone()),before)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit').fetchone()[0],count)
    def test_gateway_distinguishes_expired_replaced_and_unexpected_errors(self):
        for code in ('APPROVAL_EXPIRED','APPROVAL_REPLACED','UNAUTHORIZED_APPROVER'):
            result=approval_gateway.error_response(ValueError(code))
            self.assertEqual(result['reason_code'],code);self.assertNotEqual(result['status'],'REJECTED')
        result=approval_gateway.error_response(ValueError('FAKE_SECRET'))
        self.assertNotIn('FAKE_SECRET',json.dumps(result));self.assertEqual(result['reason_code'],'GATEWAY_ERROR')
    def test_successful_callback_gets_clear_polish_confirmation(self):
        result=approval_gateway.decision_response({'status':'APPROVED','id':self.cid})
        self.assertEqual(result['decision_status'],'APPROVED');self.assertIn('Zaakceptowano',result['status'])

class DeploymentTests(Fixture):
    def test_numbered_wazuh_warning_blocks_production_validation(self):
        import subprocess
        with patch.object(deploy.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','wazuh-analysisd: WARNING (7616): fixture')):
            with self.assertRaises(RuntimeError):deploy.validate_config(self.base)
    def fixture(self):
        root=self.base/'wazuh';target=root/'etc/rules/local_rules.xml';target.parent.mkdir(parents=True);target.write_bytes(b'base')
        self.manifest={'id':'rule-fixture001','changes':[{'path':'etc/rules/local_rules.xml','base_sha256':common.sha(b'base'),'new_sha256':common.sha(b'new')}]}
        return root,target,{'etc/rules/local_rules.xml':base64.b64encode(b'new').decode()}
    def test_release_hash_window_and_explicit_authorizations(self):
        release={'candidate_id':'rule-fixture001','manifest_sha256':'a'*64,'window_start':dt.datetime.fromtimestamp(time.time()-30,dt.timezone.utc).isoformat(),
                 'window_end':dt.datetime.fromtimestamp(time.time()+30,dt.timezone.utc).isoformat(),
                 'allow_first_production_deployment':True,'allow_manager_restart':True,'allow_rollback':True}
        self.assertTrue(deploy.validate_release(release,'rule-fixture001','a'*64))
        for delta in [{'allow_first_production_deployment':False},{'manifest_sha256':'b'*64},{'window_end':release['window_start']}]:
            with self.assertRaises(ValueError):deploy.validate_release({**release,**delta},'rule-fixture001','a'*64)
    def test_apply_and_rollback_after_failed_activation(self):
        root,target,files=self.fixture();calls=[]
        def restart():
            calls.append(1)
            if len(calls)==1:raise RuntimeError('fixture activation failure')
        journal=self.base/'db/deployment.json'
        with self.assertRaises(RuntimeError):deploy.apply_files(self.manifest,files,journal,self.base/'backup',root,validate=lambda root:None,restart=restart,health=lambda:None)
        self.assertEqual(target.read_bytes(),b'base');self.assertEqual(len(calls),2)
        self.assertEqual(common.read_json(journal)['phase'],'ROLLED_BACK')
    def test_apply_success_and_base_change_guard(self):
        root,target,files=self.fixture()
        result=deploy.apply_files(self.manifest,files,self.base/'db/deployment.json',self.base/'backup',root,validate=lambda root:None,restart=lambda:None,health=lambda:None)
        self.assertEqual(result['phase'],'DEPLOYED');self.assertEqual(target.read_bytes(),b'new')
        with self.assertRaises(ValueError):deploy.apply_files(self.manifest,files,self.base/'db/second.json',self.base/'backup2',root)
    def test_missing_release_blocks_before_any_mutation(self):
        with patch.object(deploy,'load_candidate',return_value=(self.base,{'id':'rule-fixture001'},{})),patch.object(deploy,'RELEASE',self.base/'absent'):
            with self.assertRaisesRegex(ValueError,'NOT_AUTHORIZED'):deploy.deploy('rule-fixture001',self.base)
        self.assertFalse((self.base/'database').exists())

class EffectivenessTests(unittest.TestCase):
    def test_falling_alert_count_never_means_success(self):
        a={'window':{'duration_seconds':300,'start':'a','end':'b','total':100,'decoders':{'sysmon-linux':100}}}
        b={'window':{'duration_seconds':300,'start':'c','end':'d','total':1,'decoders':{'sysmon-linux':1}}}
        self.assertEqual(effectiveness.evaluate(a,b)['status'],'HOLD')
        b['window']['decoders']={};self.assertEqual(effectiveness.evaluate(a,b)['status'],'ROLLBACK_REVIEW_REQUIRED')
    def test_dependent_detection_loss_is_flagged(self):
        a={'window':{'duration_seconds':300,'end':'a','rules':{'200151':5}}};b={'window':{'duration_seconds':300,'start':'b','rules':{}}}
        self.assertIn('DEPENDENT_DETECTION_NOT_OBSERVED:200151',effectiveness.evaluate(a,b,['200151'])['risks'])

class AIPrivacyBudgetTests(Fixture):
    def setUp(self):
        super().setUp();self.db=worker.dbopen(self.base/'ai.db')
        self.cfg={'max_requests_per_cycle':10,'circuit_breaker':{},'models':[{'id':mid,'priority':i,'rpm':10,'tpm':200000,'rpd':100} for i,mid in enumerate(['gemini-3.5-flash-lite','gemini-3.1-flash-lite','gemini-4-hydrogen','gemini-3.8-flash','gemma-4-31b-it','gemma-4-26b-a4b-it'])]}
    def tearDown(self):self.db.close();super().tearDown()
    def row(self,attempts=0,status='pending'):
        payload={'rule_id':'1000','public_xml':'<rule id="1000" level="3"/>','private_host':'PRIVATE_MARKER','mitre_findings':[{'id':'T1000','local_status':'PRIVATE_MARKER','official_status':'VALID','successors':[{'id':'T1001','local_status':'PRIVATE_MARKER','official_status':'VALID'}]}]}
        with self.db:self.db.execute('INSERT INTO tasks(id,rule_id,payload,ref_sha,source_sha,status,priority,attempts,created,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)',('fixture','1000',json.dumps(payload),'a'*64,'b'*64,status,1,attempts,time.time(),time.time()))
        return self.db.execute('SELECT * FROM tasks').fetchone()
    def test_only_public_payload_fields_leave(self):
        row=self.row();public=worker.public_payload(row)
        self.assertNotIn('PRIVATE_MARKER',json.dumps(public));self.assertEqual(public['rule_id'],'1000')
    def test_primary_retries_stop_at_four_and_preserve_review_budget(self):
        self.row();calls=[]
        def fail(*args):calls.append(1);raise worker.APIError('NETWORK_OR_TIMEOUT')
        with patch.object(worker,'build_research_prompt',return_value='public fixture'):
            worker.run_cycle(self.db,self.cfg,'fixture-key',call=fail)
        self.assertEqual(len(calls),4)
        row=self.db.execute('SELECT attempts,status FROM tasks').fetchone();self.assertEqual(tuple(row),(4,'needs_review'))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM api_usage').fetchone()[0],4)
    def test_reviewer_is_different_model_and_total_calls_bounded(self):
        self.row(attempts=4,status='done')
        with self.db:self.db.execute('INSERT INTO results VALUES(?,?,?,?)',('fixture','gemini-3.5-flash-lite','{}',time.time()))
        used=[]
        answer=json.dumps({'verdict':'AGREE',**{k:'public fixture' for k in ('mitre','logic','severity','tests','conclusion')},'issues':[]})
        def call(model,key,prompt):used.append(model);return answer,100
        with patch.object(ai_reviewer,'prompt',return_value='public fixture'):
            ai_reviewer.run(self.db,self.cfg,'fixture-key',call=call)
        self.assertEqual(len(used),1);self.assertNotEqual(used[0],'gemini-3.5-flash-lite')
        self.assertEqual(self.db.execute('SELECT attempts FROM tasks').fetchone()[0],5)
    def test_response_unknown_ids_and_missing_batch_rejected(self):
        with self.assertRaises(ValueError):worker.parse_answer('{"reviews":[]}',{'required'})
        with self.assertRaises(ValueError):ai_reviewer.validate('{"verdict":"EXECUTE"}')

class ClassificationTests(unittest.TestCase):
    def test_same_process_is_not_automatically_suppressed(self):
        cases=[]
        for i in range(2):
            cases.append({'event_id':'5','full_log_sha256':str(i),'source_record_sha256':str(i),'metadata':{'agent':{'id':'1'},'system':{'computer':'fixture','eventRecordID':str(i)},'eventdata':{'image':'test','user':'test','processGuid':'same','processId':'123'}}})
        result=candidate_generator.analyze_raw(cases)
        self.assertEqual(result['same_process_distinct_record_groups'],1);self.assertFalse(result['suppression_generated']);self.assertEqual(result['false_positives_confirmed'],0)

if __name__=='__main__':unittest.main()
