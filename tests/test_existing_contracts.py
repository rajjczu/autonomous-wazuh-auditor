"""Behavioral contracts for the inherited modules; no network or production mutations."""
import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'modules'),str(Path(__file__).resolve().parents[1])]
import alert_intelligence,noise_intelligence,environment_intelligence,gap_analysis,health_intelligence
import decision_engine,task_manager,task_executor,orchestrator,research_dispatcher,knowledge_base,upstream_sync
import proposal_engine,solution_engine,candidate_preflight,evidence_collector,candidate_generator
import detection_lab,lab_controller,lab_integrity,lab_regression,lab_sync,notify

class ExistingContracts(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def test_alert_summary_exact_count_and_no_false_positive_verdict(self):
        response={'hits':{'total':{'relation':'eq','value':24000}},'took':1,'aggregations':{
            'rules':{'buckets':[{'key':'200151','doc_count':24000,'levels':{'buckets':[{'key':3}]},'hosts':{'buckets':[]}}]},
            'decoders':{},'hosts':{},'channels':{},'hourly':{'buckets':[]}}}
        result=alert_intelligence.summarize(response,24,dt.datetime.now(dt.timezone.utc))
        self.assertTrue(result['rules'][0]['candidate_for_noise_review']);self.assertIn('not proof',result['scope'])
        response['hits']['total']['relation']='gte'
        with self.assertRaises(ValueError):alert_intelligence.summarize(response,24,dt.datetime.now(dt.timezone.utc))
    def test_noise_destination_case_and_command_privacy(self):
        now=dt.datetime.now(dt.timezone.utc);query=noise_intelligence.query('200152',now,now)
        self.assertEqual(query['aggs']['DestinationIp']['terms']['field'],'data.eventdata.DestinationIp')
        self.assertNotIn('commandLine',noise_intelligence.query('200151',now,now)['aggs'])
    def test_environment_config_never_exports_command_or_key(self):
        p=self.base/'agent.conf';p.write_text('<agent_config><localfile><log_format>command</log_format><command>PRIVATE_SECRET</command></localfile><integration><api_key>PRIVATE_SECRET</api_key></integration></agent_config>')
        result=environment_intelligence.config_summary(p);self.assertNotIn('PRIVATE_SECRET',json.dumps(result))
        with self.assertRaises(ValueError):environment_intelligence.agents_from('unrecognized')
    def test_gap_inventory_does_not_claim_detection_coverage(self):
        result=gap_analysis.classify({'T1000':{'name':'fixture','revoked':False,'deprecated':False}}, {},[])
        self.assertEqual(result[0]['status'],'NO_RULE_MAPPING');self.assertEqual(result[0]['assessment'],'CONTEXT_REQUIRED')
    def test_health_check_exception_is_unknown(self):
        results={}
        def bad():raise OSError('fixture')
        health_intelligence.check('fixture',bad,results);self.assertEqual(results['fixture']['status'],'UNKNOWN')
    def test_decision_noise_is_advisory(self):
        result=decision_engine.build({'alert-intelligence-24h.json':{'rules':[{'candidate_for_noise_review':True,'rule_id':'200151','count':100}]}})
        row=next(r for r in result if r['id']=='noise:200151')
        self.assertEqual(row['status'],'HOLD_MANUAL_REVIEW');self.assertIn('regression',row['next_action'])
    def test_task_reopen_and_disappearance_do_not_resolve(self):
        (self.base/'database').mkdir();db=task_manager.connect(self.base);current=dt.datetime.now(dt.timezone.utc)
        task={'id':'fixture','priority':'P2','evidence':{},'next_action':'verify'}
        task_manager.sync(db,{'time':current.isoformat(),'sources':{},'tasks':[task]},current)
        task_manager.change(db,'fixture','RESOLVED','fixture')
        second=current+dt.timedelta(seconds=1)
        task_manager.sync(db,{'time':second.isoformat(),'sources':{},'tasks':[task]},second)
        third=second+dt.timedelta(seconds=1)
        task_manager.sync(db,{'time':third.isoformat(),'sources':{},'tasks':[]},third)
        row=db.execute('SELECT status,present FROM tasks').fetchone();self.assertEqual(tuple(row),('OPEN',0));db.close()
    def test_executor_iowait_only_observes(self):
        (self.base/'reports').mkdir();(self.base/'reports/health-intelligence-latest.json').write_text(json.dumps({'checks':{'iowait':{'status':'CRITICAL'}}}))
        result=task_executor.diagnose('health:iowait',self.base,None)
        self.assertIn('no restart',result['recommendation'])
    def test_orchestrator_does_not_log_child_stderr(self):
        (self.base/'reports').mkdir()
        with patch.object(orchestrator.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','PRIVATE_SECRET')),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(orchestrator.run(self.base),1)
        self.assertNotIn('PRIVATE_SECRET',(self.base/'reports/orchestrator-latest.json').read_text())
    def test_research_citations_are_restricted_to_provided_public_sources(self):
        answer=json.dumps({'verdict':'GUIDANCE_SUPPORTED','analysis':'public','checks':[],'risks':[],'citations':['invented']})
        with self.assertRaises(ValueError):research_dispatcher.validate(answer,[{'id':'rules'}],False)
        self.assertNotIn('192.168.',research_dispatcher.prompt('noise:200153',[]))
    def test_knowledge_search_tokenization_prevents_fts_syntax_injection(self):
        self.assertTrue(knowledge_base.REPOS['sigma'][0].startswith('https://github.com/'))
        with self.assertRaises(ValueError):knowledge_base.search('" ()')
    def test_upstream_dirty_tree_is_preserved(self):
        (self.base/'data/upstream/sigma').mkdir(parents=True)
        with patch.object(upstream_sync,'BASE',self.base),patch.object(upstream_sync,'git',side_effect=['https://github.com/SigmaHQ/sigma.git','dirty']):
            with self.assertRaisesRegex(ValueError,'not clean'):upstream_sync.sync_repo('sigma',upstream_sync.REPOS['sigma'])
    def test_proposal_incompatible_mitre_cannot_generate_xml(self):
        xml='<rule id="1000" level="3"><mitre><id>T1000</id></mitre></rule>'
        row={'id':'fixture','rule_id':'1000','ref_sha':'a','source_sha':'b','model':'primary','reviewer':'other','independent':json.dumps({'verdict':'AGREE','mitre':'T1001'}),
             'payload':json.dumps({'public_xml':xml,'mitre_findings':[{'id':'T1000','successors':[{'id':'T1001'}]}]}),
             'review':json.dumps({'requires_context':False,'mitre_recommendations':['T1001']})}
        result=proposal_engine.propose(row,{'T1000':'REVOKED','T1001':'VALID'},{},'a',lambda row,xml:True)
        self.assertIsNone(result['candidate_xml']);self.assertEqual(result['status'],'HOLD')
    def test_solution_observation_does_not_become_a_deployment(self):
        current=dt.datetime.now(dt.timezone.utc)
        row={'id':'health:iowait','priority':'P1','last_seen':current.isoformat()}
        state={'health:iowait':{'status':'HOLD_MANUAL_REVIEW','epoch':current.timestamp(),'result':{'diagnosis':{'evidence':{'iowait':90}}}}}
        result=solution_engine.build([row],state,{},current.timestamp())[0]
        self.assertIn('OBSERVE_ONLY',result['blockers']);self.assertFalse(result['deployment_allowed'])
    def test_preflight_dependency_cycle_terminates_and_is_conservative(self):
        rules=[{'id':'1','file':'a','groups':['g'],'conditions':{}},{'id':'2','file':'b','groups':[],'conditions':{'if_sid':['1']}},{'id':'3','file':'c','groups':[],'conditions':{'if_sid':['2']}}]
        definitions,deps,edges=candidate_preflight.closure(rules,'1');self.assertEqual(deps,['2','3'])
    def test_evidence_selected_fields_exclude_command_line(self):
        self.assertFalse(any('commandLine' in name for name in evidence_collector.fields('200151')))
        response={'_shards':{'failed':0},'hits':{'hits':[{'_source':{'rule':{'id':'unexpected'}}}]}}
        with self.assertRaises(ValueError):evidence_collector.summarize('200151',response,20)
    def test_legacy_generator_rejects_wrong_event_type(self):
        with self.assertRaises(ValueError):candidate_generator.analyze({'rule_id':'200151','events':[{}],'sample_count':1})
    def test_detection_sequence_partial_output_cannot_pass(self):
        ids,valid=detection_lab.parse_sequence('**Phase 1: Completed pre-decoding.\n', ['fixture'])
        self.assertFalse(valid)
    def test_controller_version_signature_requires_real_fields(self):
        result=lab_controller.version_signature({'stdout':'WAZUH_VERSION="v4.14.11"\nWAZUH_TYPE="server"\n'})
        self.assertNotIn('WAZUH_REVISION',result)
    def test_integrity_scope_excludes_secrets(self):
        self.assertIn('"etc/decoders"',lab_integrity.MANIFEST_CODE)
        for name in ['client.keys','admin-key.pem','gemini.key']:self.assertNotIn(name,lab_integrity.MANIFEST_CODE)
    def test_lab_runner_rejects_arbitrary_shell(self):
        for command in [['bash','-c','fixture'],[detection_lab.BIN,'-U','1:3:x;invalid']]:
            with self.assertRaises(ValueError):lab_regression.sandbox_runner(command)
    def test_sync_no_drift_does_not_restart(self):
        self.assertTrue(lab_sync.equal({'missing':[],'extra':[],'changed':[],'ruleset_match':True}))
        self.assertFalse(lab_sync.equal({'missing':[],'extra':[],'changed':['a'],'ruleset_match':True}))
    def test_notify_error_never_logs_token_or_response_body(self):
        cfg=self.base/'telegram.json';cfg.write_text(json.dumps({'bot_token':'FAKE_TOKEN_SECRET','chat_id':123}))
        output=io.StringIO()
        error=urllib.error.HTTPError('https://api.telegram.org/FAKE_TOKEN_SECRET',401,'fixture',{},None)
        with patch.object(notify,'CONFIG',cfg),patch.object(notify.urllib.request,'build_opener') as opener,contextlib.redirect_stdout(output):
            opener.return_value.open.side_effect=error
            self.assertFalse(notify.notify('fixture','fixture','ERROR',base=self.base))
        self.assertNotIn('FAKE_TOKEN_SECRET',output.getvalue())

if __name__=='__main__':unittest.main()
