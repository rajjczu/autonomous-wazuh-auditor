import json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'modules'))
import machine_telemetry as t
import monitor_store as store
import security_watch as sec
import reference_updates as refs
import noise_review_cards as noise
import approval_engine as approvals
import auditor_common as common

class Fixture(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=Path(self.temp.name);(self.base/'reports').mkdir();(self.base/'database').mkdir()
 def tearDown(self):self.temp.cleanup()
class StateTests(Fixture):
 def test_uncertain_not_retried(self):
  calls=[]
  def fail():calls.append(1);raise TimeoutError()
  with store.connect(self.base) as db:
   self.assertEqual(store.notice(db,'x','TEST',fail),'SEND_UNCERTAIN');self.assertEqual(store.notice(db,'x','TEST',fail),'ALREADY_RECORDED')
  self.assertEqual(calls,[1])
 def test_gap_resets_sustained_alarm(self):
  state={};self.assertEqual(t.transitions(state,{'IO':(True,600)},1000),[]);self.assertEqual(t.transitions(state,{'IO':(True,600)},2000),[])
 def test_one_incident_and_recovery(self):
  state={};events=[]
  for epoch in range(1000,1720,60):events+=t.transitions(state,{'IO':(True,600)},epoch)
  self.assertEqual([x[1] for x in events],['OPEN'])
  for epoch in range(1720,2140,60):events+=t.transitions(state,{'IO':(False,600)},epoch)
  self.assertEqual([x[1] for x in events],['OPEN','RECOVERED'])
 def test_cpu_excludes_iowait(self):self.assertEqual(t.cpu_delta([0]*8,[10,0,10,20,60,0,0,0]),{'cpu_percent':20,'iowait_percent':60})
 def test_disk_math(self):
  row=t.disk_delta({'x':[0]*11},{'x':[10,0,20,100,10,0,40,300,4,1000,5000]},1)[0]
  self.assertEqual((row['await_ms'],row['queue_depth'],row['iops']),(20,5,20))
class SecurityTests(Fixture):
 def hit(self):return {'_source':{'agent':{'id':'001'},'package':{'name':'x','version':'1'},'vulnerability':{'id':'CVE-2026-12345','severity':'High','description':'a'}}}
 def test_description_not_identity(self):
  h=self.hit();a=sec.vulnerability_record(h);h['_source']['vulnerability']['description']='b';self.assertEqual(a['key'],sec.vulnerability_record(h)['key'])
 def test_endpoint_denied(self):
  client=object.__new__(sec.Indexer);client.index='wazuh-alerts-4.x-*'
  with self.assertRaises(ValueError):client.call('/_cluster/settings',{})
 def test_failed_query_preserves_cursor(self):
  class Failed:
   def scan(self,*a):raise RuntimeError('INCOMPLETE')
  with self.assertRaises(RuntimeError):sec.alerts(self.base,Failed(),epoch=2000)
  with store.connect(self.base) as db:self.assertIsNone(store.get(db,'alert_checkpoint'))
 def test_inventory_diff_and_dedup(self):
  hit=self.hit()
  class Client:
   def scan(self,*a):return [hit,hit]
  with patch('telegram_reports.send'):
   first=sec.vulnerabilities(self.base,Client());second=sec.vulnerabilities(self.base,Client())
  self.assertEqual(first['total_package_findings'],1);self.assertEqual(second['new'],0);self.assertFalse(second['initial_baseline'])
class ReferenceTests(unittest.TestCase):
 def test_numeric_versions(self):
  index={'collections':[{'versions':[{'version':v,'url':refs.ROOT+f'enterprise-attack/enterprise-attack-{v}.json'} for v in ('9.1','20.1','20.0','1.0-beta')]}]}
  self.assertEqual(refs.latest(index,'enterprise')['version'],'20.1')
 def test_untrusted_url(self):
  with self.assertRaises(ValueError):refs.download('https://example.com/x',100)
 def test_truncated_stix(self):
  with self.assertRaises(ValueError):refs.validate(b'{"type":"bundle","objects":[]}','enterprise','20.1')
class NoiseTests(unittest.TestCase):
 def test_transitive_high_blocks(self):
  tree={'1':{'level':3,'parents':[]},'2':{'level':5,'parents':['1']},'3':{'level':15,'parents':['2']}}
  c=noise.card({'rule_id':'1','count':9999,'levels':[3]},tree)
  self.assertIn('3',c['high_descendants']);self.assertFalse(c['confirmed_false_positive']);self.assertFalse(c['deployment_allowed'])
 def test_volume_not_fp(self):
  c=noise.card({'rule_id':'1','count':9999,'levels':[3]},{'1':{'level':3,'parents':[]}})
  self.assertEqual(c['status'],'FP_REVIEW_REQUIRED');self.assertFalse(c['confirmed_false_positive'])
class ReminderTests(Fixture):
 def test_expired_approval_not_reoffered_or_consumed(self):
  manifest={'id':'decoder-test001','changes':[]};mh=common.manifest_hash(manifest)
  with approvals.connect(self.base) as db:db.execute('INSERT INTO approvals(nonce,candidate_id,manifest_sha256,report_sha256,expires,status,chat_id,updated) VALUES(?,?,?,?,?,?,?,?)',('a'*24,manifest['id'],mh,'old',1,'APPROVED',123,1))
  with patch.object(approvals,'checked_candidate',return_value=(self.base,manifest,{'status':'PASS'})):
   with patch.object(approvals,'telegram') as send:r=approvals.offer(manifest['id'],self.base,configured={'chat_id':123})
  self.assertTrue(r['already_offered']);self.assertTrue(r['execution_authorization_expired']);send.assert_not_called()
  with self.assertRaises(ValueError):approvals.consume(manifest['id'],mh,'old',self.base)
class GatewayCredentialTests(unittest.TestCase):
 def test_numeric_chat_string_compares_to_integer_policy(self):
  import approval_gateway
  class Socket:
   def settimeout(self,t):pass
   def recv(self,n):return b'{"query":"technical_credentials"}\n'
  with patch('auditor_common.read_json',return_value={'chat_id':'123','bot_token':'FAKE_ONLY'}):
   reply=approval_gateway.handle(Socket(),42,{'bot_uid':42,'chat_id':123})
  self.assertEqual(reply['chat_id'],123);self.assertEqual(reply['token'],'FAKE_ONLY')
class ProductionBlockerTests(Fixture):
 def test_known_blocker_does_not_offer_another_button(self):
  import production_workflow
  common.atomic(self.base/'reports/production-workflow-preflight-latest.json',{'readiness':'BLOCKED','mitre_blocker':True})
  with patch.object(production_workflow,'offer') as send:
   result=production_workflow.offer_latest(self.base,{'chat_id':123})
  self.assertEqual(result['readiness'],'BLOCKED');send.assert_not_called()
if __name__=='__main__':unittest.main()
