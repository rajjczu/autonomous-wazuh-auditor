import io,json
from pathlib import Path
import sys,tempfile,unittest
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'modules'),str(Path(__file__).resolve().parents[1])]
import auditor_common as common
import candidate_factory,decoder_intelligence,candidate_test_engine,zabbix_metrics,pipeline,ai_model_health,ai_worker
import suppression_review
import xml.etree.ElementTree as ET

class Contracts(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def xml_fixture(self,count=2):
        wazuh=self.base/'ossec'
        for d in ('etc/decoders','ruleset/decoders'):(wazuh/d).mkdir(parents=True)
        (wazuh/'etc/ossec.conf').write_text('<ossec_config><ruleset><decoder_dir>ruleset/decoders</decoder_dir><decoder_dir>etc/decoders</decoder_dir></ruleset></ossec_config>')
        source=''.join('<decoder name="sysmon-%d"><regex>x</regex><order>DestinationIp</order></decoder>'%i for i in range(count))
        (wazuh/'etc/decoders/decoder-linux-sysmon.xml').write_text(source)
        (wazuh/'etc/decoders/local_decoder.xml').write_text(source+'<decoder name="unrelated"><regex>keep</regex></decoder>')
        return wazuh
    def test_decoder_inventory_duplicates_are_not_duplicate_alert_claims(self):
        result=decoder_intelligence.inventory(self.xml_fixture())
        self.assertEqual(len(result['duplicates']),2);self.assertFalse(result['parse_errors'])
        self.assertIn('not proof',result['scope']);self.assertIn('DestinationIp',result['definitions'][0]['fields'])
    def test_factory_manifest_is_immutable_and_preserves_other_decoders(self):
        wazuh=self.xml_fixture(58)
        with patch('raw_evidence_collector.load_cases',return_value=([{'event_id':e} for e in ('1','3','5')],'a'*64)),patch.object(candidate_factory,'load_cases',return_value=([{'event_id':e} for e in ('1','3','5')],'a'*64)),patch('lab_integrity.manifest',return_value={'errors':[],'files':{},'ruleset_hash':'fixture'}):
            result=candidate_factory.redundant_sysmon(self.base,wazuh,'sample-fixture001')
            folder=self.base/'proposals/candidates'/result['id'];payload=folder/'payload.xml'
            self.assertIn('unrelated',payload.read_text());self.assertNotIn('sysmon-',payload.read_text())
            self.assertEqual(candidate_factory.redundant_sysmon(self.base,wazuh,'sample-fixture001')['id'],result['id'])
            common.atomic(folder/'state.json',{**result,'status':'TESTED_PENDING_HUMAN_REVIEW'})
            self.assertEqual(candidate_factory.redundant_sysmon(self.base,wazuh,'sample-fixture001')['status'],'TESTED_PENDING_HUMAN_REVIEW')
            payload.write_text('tampered')
            with self.assertRaises(ValueError):candidate_factory.redundant_sysmon(self.base,wazuh,'sample-fixture001')
    def test_candidate_artifact_traversal_is_rejected(self):
        folder=self.base/'proposals/candidates/rule-fixture001';folder.mkdir(parents=True)
        common.atomic(folder/'manifest.json',{'id':'rule-fixture001','type':'rule','expected_results':{'comparison':'EXACT_EQUIVALENCE'},'changes':[{'path':'etc/rules/local_rules.xml','artifact':'../../passwd'}]})
        with self.assertRaises(ValueError):candidate_test_engine.load_candidate(self.base,'rule-fixture001')
    def test_superseded_archive_does_not_replace_current_candidate(self):
        import os,time
        active=self.base/'proposals/candidates/decoder-current000/state.json'
        archive=self.base/'proposals/candidates/decoder-archive000/state.json'
        common.atomic(active,{'id':'decoder-current000','status':'TESTED_PENDING_HUMAN_REVIEW'})
        common.atomic(archive,{'id':'decoder-archive000','status':'SUPERSEDED'})
        os.utime(archive,(time.time()+10,time.time()+10))
        self.assertEqual(pipeline.latest_candidate(self.base)['id'],'decoder-current000')
    def test_pipeline_records_failure_then_can_continue(self):
        report={'results':[],'status':'OK'}
        def bad():raise RuntimeError('fixture')
        self.assertIsNone(pipeline.stage(report,'fixture',bad))
        self.assertEqual(pipeline.stage(report,'later',lambda:{'status':'READY'}),{'status':'READY'})
        self.assertEqual(report['status'],'REVIEW');self.assertEqual(len(report['results']),2)
    def test_live_effectiveness_collection_activates_only_after_real_deployment(self):
        with patch('effectiveness_monitor.capture',return_value={'assessment':{'status':'HOLD'}}) as capture:
            pipeline.monitor_cycle(self.base);self.assertFalse(capture.call_args.kwargs['live'])
            common.atomic(self.base/'reports/deployment-latest.json',{'phase':'DEPLOYED'})
            pipeline.monitor_cycle(self.base);self.assertTrue(capture.call_args.kwargs['live'])
    def test_missing_metrics_sources_are_visible_without_private_payload(self):
        result=zabbix_metrics.collect(self.base)
        self.assertEqual(result['reports']['pipeline-latest.json']['status'],'UNAVAILABLE')
        self.assertEqual(result['orchestrator_state'],3);self.assertNotIn('full_log',json.dumps(result))
    def test_model_discovery_handles_errors_without_secret_output(self):
        (self.base/'database').mkdir();conf=self.base/'conf';conf.mkdir();(conf/'gemini.key').write_text('FAKE_SECRET')
        cfg={'models':[{'id':'gemini-3.5-flash-lite','rpm':1,'tpm':1,'rpd':1}]}
        with patch.object(ai_worker,'CONF',conf),patch.object(ai_worker,'config',return_value=cfg),patch.object(ai_worker.OPENER,'open',side_effect=OSError('FAKE_SECRET')):
            result=ai_model_health.check(self.base)
        self.assertNotIn('FAKE_SECRET',json.dumps(result));self.assertEqual(result['status'],'OSError')
    def test_identity_only_suppression_is_held_for_review(self):
        node=ET.fromstring('<rule id="230010" level="0"><if_sid>200151,200152,200153</if_sid><field name="eventdata.user">fixture</field></rule>')
        result=suppression_review.assess(node)
        self.assertEqual(result['risk'],'BROAD_IDENTITY_CONTEXT_EXCEPTION');self.assertFalse(result['confirmed_false_positive'])
        self.assertNotIn('fixture',json.dumps(result))

if __name__=='__main__':unittest.main()
