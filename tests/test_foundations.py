import base64
import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import raw_evidence_collector as raw
import wazuh_xml as xml
import logtest_parser as parser
import sandbox_transaction as transaction
import candidate_test_engine as engine

class LocalFixture(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()

class CommonTests(LocalFixture):
    def test_configuration_change_and_new_optional_file_change_fingerprint(self):
        (self.root/'etc').mkdir();(self.root/'etc/ossec.conf').write_text('fixture')
        before=common.configuration_fingerprint(self.root)
        self.assertIsNone(before['etc/local_internal_options.conf'])
        (self.root/'etc/local_internal_options.conf').write_text('new fixture')
        self.assertNotEqual(common.configuration_fingerprint(self.root),before)
    def test_atomic_preserves_existing_directory_mode(self):
        self.root.chmod(0o750);common.atomic(self.root/'result.json',{'valid':1})
        self.assertEqual(self.root.stat().st_mode&0o777,0o750)
        self.assertEqual((self.root/'result.json').stat().st_mode&0o777,0o600)
    def test_symlink_and_traversal_rejected(self):
        (self.root/'link').symlink_to(self.root/'outside')
        with self.assertRaises(ValueError):common.atomic(self.root/'link',{})
        for path in ['../etc/ossec.conf','etc/rules/../../passwd','/etc/rules/a.xml']:
            with self.assertRaises(ValueError):common.relative_xml(path)
    def test_lock_contention(self):
        with common.locked(self.root/'test.lock'):
            with self.assertRaises(BlockingIOError):
                with common.locked(self.root/'test.lock'):pass

class RawTests(LocalFixture):
    def make(self,count=30):
        events=[]
        for i in range(count):
            eid=('1','3','5')[i%3]
            events.append({'timestamp':'2026-11-18T20:18:27+00:00','decoder':{'name':'sysmon-linux'},'full_log':'fixture-'+str(i),
                           'data':{'system':{'eventID':eid,'eventRecordID':str(i)},'eventdata':{'image':'image-'+str(i%4),'user':'test'}}})
        p=self.root/'archives.json';p.write_text('\n'.join(json.dumps(e) for e in events)+'\n')
        return p
    def test_bounded_and_diverse(self):
        p=self.make();cases,info=raw.bounded_sample(p,byte_limit=2048,per_id=2)
        self.assertLessEqual(info['bytes_read'],2048)
        self.assertLessEqual(len(cases),6)
        self.assertEqual({r['event_id'] for r in cases},{'1','3','5'})
        self.assertTrue(all(r['full_log_sha256']==common.sha(r['full_log'].encode()) for r in cases))
    def test_record_bound_and_bad_input(self):
        p=self.make();cases,info=raw.bounded_sample(p,record_limit=2)
        self.assertEqual(info['records_examined'],2);self.assertTrue(info['record_limit_reached'])
        with self.assertRaises(ValueError):raw.bounded_sample(p,byte_limit=10**8)
    def test_repository_integrity_permissions_and_privacy(self):
        report=raw.collect(self.root,self.make(),per_id=2)
        cases,digest=raw.load_cases(self.root,report['sample_id'])
        self.assertEqual(len(cases),6)
        self.assertNotIn('fixture-',json.dumps(report))
        folder=self.root/'data/private/evidence'/report['sample_id']
        self.assertEqual(folder.stat().st_mode&0o777,0o700)
        self.assertTrue(all(p.stat().st_mode&0o777==0o600 for p in folder.iterdir()))
        target=folder/'cases.jsonl';target.write_text('{}')
        with self.assertRaises(ValueError):raw.load_cases(self.root,report['sample_id'])
    def test_retention_bounded_and_refuses_foreign(self):
        repository=common.safe_dir(self.root/'repo');old=common.safe_dir(repository/'sample-old000000')
        (old/'case.json').write_bytes(b'x'*10);os.utime(old,(1,1))
        raw.prune(repository,5,time.time(),maximum=20);self.assertFalse(old.exists())
        (repository/'foreign').write_text('preserve')
        with self.assertRaises(ValueError):raw.prune(repository,1,time.time())

class XMLTests(unittest.TestCase):
    def test_wazuh_regex_literal_and_multiple_roots(self):
        tree=xml.parse_text('<decoder name="a"><regex>foo\\<bar & baz</regex></decoder><decoder name="b"/>')
        self.assertEqual(len(tree),2)
        self.assertEqual(tree[0].findtext('regex'),'foo\\<bar & baz')
    def test_only_identical_sysmon_removed(self):
        a='<decoder name="sysmon-linux"><prematch>x</prematch></decoder>'
        other='<decoder name="custom"><regex>y</regex></decoder>'
        output,names=xml.remove_redundant('<!--keep-->\n'+a+other,a)
        self.assertEqual(names,['sysmon-linux']);self.assertIn(other,output);self.assertIn('<!--keep-->',output)
        with self.assertRaises(ValueError):xml.remove_redundant(a,a.replace('>x<','>different<'))
    def test_entity_declarations_rejected(self):
        with self.assertRaises(ValueError):xml.parse_text('<!DOCTYPE a><decoder name="x"/>')
    def test_wazuh_comment_with_double_hyphen(self):
        tree=xml.parse_text('<!-- example -- accepted by Wazuh --> <decoder name="x"/>')
        self.assertEqual(tree[0].get('name'),'x')
    def test_meaningful_regex_whitespace_not_canonicalized_away(self):
        a=xml.parse_text('<decoder name="sysmon"><regex> x</regex></decoder>')[0]
        b=xml.parse_text('<decoder name="sysmon"><regex>x</regex></decoder>')[0]
        self.assertNotEqual(xml.canonical_node(a),xml.canonical_node(b))

OUTPUT="""Starting wazuh-logtest v4.14.11
Type one log per line
**Phase 1: Completed pre-decoding.
 full event: 'fixture'
**Phase 2: Completed decoding.
 name: 'sysmon-linux'
 DestinationIp: '203.0.113.1'
**Phase 3: Completed filtering (rules).
 id: '200152'
 level: '3'
 groups: '['sysmon-linux']'
 mitre.id: '['T1000']'
**Alert to be generated.
"""

class ParserTests(unittest.TestCase):
    def test_keeps_all_fields_and_mitre(self):
        result=parser.parse(OUTPUT,['fixture'])[0]
        self.assertEqual(result['decoder']['DestinationIp'],'203.0.113.1')
        self.assertIn('mitre.id',result['rule'])
    def test_rejects_partial_unknown_warning_and_wrong_echo(self):
        for out,events in [(OUTPUT,['wrong']), (OUTPUT,['fixture','missing']),
                           (OUTPUT+'unknown output\n',['fixture']), (OUTPUT+'WARNING: failed\n',['fixture']),
                           (OUTPUT.replace(" level: '3'\n",''),['fixture'])]:
            with self.assertRaises(ValueError):parser.parse(out,events)
    def test_semantic_difference_detected(self):
        before=parser.parse(OUTPUT,['fixture']);after=parser.parse(OUTPUT.replace("level: '3'","level: '0'"),['fixture'])
        self.assertEqual(parser.differences(before,after)[0]['sections'],['rule'])
    def test_declared_rule_change_requires_complete_positive_and_negative_outputs(self):
        import copy
        a=parser.parse(OUTPUT,['fixture'])[0]
        before=[a,copy.deepcopy(a)];after=copy.deepcopy(before);after[0]['rule']['id']='100100'
        contract={'comparison':'DECLARED_EXPECTATIONS','assertions':[
            {'case_index':0,'role':'positive','baseline_sha256':common.sha(common.canonical(before[0])),'expected':after[0]},
            {'case_index':1,'role':'negative','baseline_sha256':common.sha(common.canonical(before[1])),'expected':after[1]}]}
        self.assertEqual(len(engine.compare_results(before,after,contract)),1)
        contract['assertions']=contract['assertions'][:1]
        with self.assertRaises(ValueError):engine.compare_results(before,after,contract)
    def test_no_full_log_requires_verified_policy_and_all_source_identifiers(self):
        output=OUTPUT.replace(" full event: 'fixture'\n",'').replace(" name: 'sysmon-linux'\n"," name: 'sysmon-linux'\n system.eventID: '3'\n system.eventRecordID: '100'\n system.systemTime: '2026-11-18T20:00:00Z'\n")
        identity={'system.eventID':'3','system.eventRecordID':'100','system.systemTime':'2026-11-18T20:00:00Z'}
        result=parser.parse(output,['fixture'],[identity],{'200152'})
        self.assertEqual(result[0]['predecoder']['event_verification'],'NO_FULL_LOG_WITH_EXACT_SOURCE_RECORD_IDENTITY')
        with self.assertRaises(ValueError):parser.parse(output,['fixture'],[identity],set())
        with self.assertRaises(ValueError):parser.parse(output,['fixture'],[{**identity,'system.eventRecordID':'wrong'}],{'200152'})
        with self.assertRaises(ValueError):parser.parse(output,['fixture'],[{'system.eventID':'3'}],{'200152'})
    def test_payload_warning_word_is_data_but_real_diagnostic_is_not(self):
        output=OUTPUT.replace(" groups:"," description: 'WARNING: a fixture string'\n groups:")
        self.assertTrue(parser.parse(output,['fixture']))
        with self.assertRaises(ValueError):parser.parse(OUTPUT+'wazuh-logtest: WARNING (7616): fixture\n',['fixture'])

class TransactionTests(LocalFixture):
    def setUp(self):
        super().setUp()
        self.fs=self.root/'ossec';self.home=self.root/'transactions'
        for directory in transaction.DIRECTORIES:(self.fs/directory).mkdir(parents=True)
        (self.fs/'etc/ossec.conf').write_text('sandbox fixture')
        self.target=self.fs/'etc/decoders/local_decoder.xml';self.target.write_bytes(b'baseline')
        self.patches=[patch.object(transaction,'ROOT',self.fs),patch.object(transaction,'HOME',self.home),
                      patch.object(transaction,'identity',return_value={'fixture':True}),patch.object(transaction,'command'),patch.object(transaction,'health',return_value=True)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        super().tearDown()
    def begin(self):
        before=transaction.snapshot();new=b'candidate'
        request={'op':'begin','id':'txn-fixture00001','candidate_sha256':'a'*64,'baseline_sha256':common.sha(common.canonical(before)),
                 'changes':[{'path':'etc/decoders/local_decoder.xml','base_sha256':common.sha(b'baseline'),'new_sha256':common.sha(new)}]}
        transaction.dispatch(request)
        return request,new,before
    def test_restore_after_interruption_and_replay(self):
        req,new,before=self.begin()
        transaction.dispatch({'op':'install','id':req['id'],'files':{'etc/decoders/local_decoder.xml':base64.b64encode(new).decode()}})
        self.assertEqual(self.target.read_bytes(),new)
        # Simulate a killed controller. An independent recovery uses the journal.
        result=transaction.dispatch({'op':'recover','force':True})
        self.assertEqual(result['pending'],0);self.assertEqual(transaction.snapshot(),before)
        self.assertTrue(transaction.dispatch({'op':'restore','id':req['id']})['verified'])
        with self.assertRaises(ValueError):transaction.dispatch(req)
    def test_tampered_payload_never_installed(self):
        req,new,before=self.begin()
        with self.assertRaises(ValueError):transaction.dispatch({'op':'install','id':req['id'],'files':{'etc/decoders/local_decoder.xml':base64.b64encode(b'evil').decode()}})
        self.assertEqual(self.target.read_bytes(),b'baseline')
    def test_backup_corruption_is_not_reported_restored(self):
        req,new,before=self.begin()
        (transaction.job_path(req['id'])/'backup/etc/decoders/local_decoder.xml').write_bytes(b'corrupt')
        with self.assertRaises(ValueError):transaction.dispatch({'op':'restore','id':req['id']})
        self.assertEqual(transaction.state_load(req['id'])['phase'],'RECOVERY_FAILED')
    def test_stale_baseline_and_wrong_host_fail_closed(self):
        req,new,before=self.begin()
        with self.assertRaises(ValueError):transaction.dispatch({**req,'id':'txn-another00001'})
        with patch.object(transaction,'identity',side_effect=ValueError('NOT_SANDBOX')):
            with self.assertRaises(ValueError):transaction.dispatch({'op':'recover','force':True})

if __name__=='__main__':unittest.main()
