import copy,datetime as dt,io,json,pathlib,sqlite3,sys,tempfile,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import adaptive_agent as agent
import adaptive_protocol as protocol
import adaptive_models as models
import adaptive_research as research
import adaptive_xml as xml

SOURCE={'id':'wazuh_decoders','url':research.DOCS['wazuh_decoders'],'sha256':'a'*64,'text':'Public Wazuh decoder documentation with local isolated regression tests.'}
def action(tool,args=None):return {'tool':tool,'args':args or {},'hypothesis':'Sprawdzam hipotezę na podstawie poprzedniego wyniku.','citations':[]}
class Planner:
 def __init__(self,steps):self.steps=iter(steps);self.observations=[]
 def choose(self,problem,observations,sources,failure):
  self.observations.append(copy.deepcopy(observations));value=next(self.steps)
  if isinstance(value,Exception):raise value
  return value,'fixture-model-a'
 def review(self,*args):return {'model':'fixture-model-b','verdict':'AGREE','reason':'Izolowany test strategii jest uzasadniony.','citations':[SOURCE['id']]}
class FakeTools:
 def __init__(self,fail_first=False):self.executed=[];self.fail_first=fail_first
 def execute(self,a,state):
  self.executed.append(a['tool'])
  if self.fail_first and len(self.executed)==1:raise ValueError('NO_IDENTICAL_DECODERS')
  if a['tool']=='search_public':state['sources']=[SOURCE];return {'public_status':'SOURCES_FOUND','public_result':{},'private_result':{}}
  return {'public_status':'OK','public_result':{},'private_result':{}}

class ProtocolTests(unittest.TestCase):
 def test_single_json_action_and_singleton_array_are_supported(self):
  a=action('inspect_runtime');self.assertEqual(protocol.parse_action(json.dumps(a)),protocol.parse_action(json.dumps([a])))
 def test_command_path_and_unknown_tool_are_rejected(self):
  for a in [action('shell',{'command':'fixture-command'}),action('inspect_runtime',{'path':'/fixture'}),action('prepare_xml',{'operation':'deduplicate_decoders','source_ref':'../../fixture'}),action('inspect_runtime',{'code':'print(1)'})]:
   with self.subTest(a=a),self.assertRaises(ValueError):protocol.parse_action(json.dumps(a))
 def test_multiple_actions_cannot_smuggle_a_second_operation(self):
  with self.assertRaises(ValueError):protocol.parse_action(json.dumps([action('inspect_runtime'),action('inspect_rules')]))
 def test_public_prompt_excludes_private_fields_paths_and_values(self):
  private='PRIVATE_SENTINEL_NO_EXPORT'
  p={'domain':'decoder_integrity','title':private,'path':'/fixture/'+private,'raw_log':private,'cve':'CVE-2026-9277'}
  o=[{'tool':'inspect_decoders','public_status':'DECODERS_INSPECTED','private_result':{'xml':private},'public_result':{'secret':private,'operations':[{'operation':'deduplicate_decoders','source_ref':'D1','reference_ref':'D2','path':private}]}}]
  prompt=protocol.planner_prompt(*models.public_context(p,o,[SOURCE]))
  self.assertNotIn(private,prompt);self.assertIn('D1',prompt);self.assertIn('CVE-2026-9277',prompt)
 def test_confirmed_local_findings_are_visible_as_public_symbols(self):
  p,o,s=models.public_context({'domain':'decoder_integrity'},[{'tool':'inspect_decoders','public_status':'DECODERS_INSPECTED','public_result':{'diagnosis_codes':['EXACT_DUPLICATE_DEFINITIONS','PRIVATE_SENTINEL']}}],[])
  self.assertEqual(o[0]['diagnosis_codes'],['EXACT_DUPLICATE_DEFINITIONS']);self.assertIn('maintenance',p['question'])
 def test_public_query_removes_addresses_and_arbitrary_private_words(self):
  tokens=research.public_query('wazuh decoder PRIVATE_SENTINEL_NO_EXPORT https://fixture.invalid/secret')
  self.assertEqual(tokens,['wazuh','decoder'])
 def test_guidance_cannot_overflow_a_telegram_card(self):
  a=action('publish_vulnerability_guidance',{'cve':'CVE-2026-99999','meaning':'m'*351,'exposure_check':'Check','remediation':'Fix'})
  with self.assertRaises(ValueError):protocol.parse_action(json.dumps(a))
 def test_public_fetch_rejects_model_supplied_urls(self):
  with self.assertRaises(ValueError):research.fetch('http://localhost/fixture')
 def test_dynamic_search_uses_verified_public_index_and_query(self):
  with tempfile.TemporaryDirectory() as d:
   base=pathlib.Path(d);(base/'database').mkdir()
   with sqlite3.connect(base/'database/knowledge.db') as db:
    db.execute('CREATE VIRTUAL TABLE docs USING fts5(repo UNINDEXED,path,commit_id UNINDEXED,sha256 UNINDEXED,content)')
    db.execute('INSERT INTO docs VALUES(?,?,?,?,?)',('socfortress','fixture.xml','b'*40,'c'*64,'decoder field mapping fixture'))
   result=research.search('decoder mapping',base,fetcher=lambda name,base:{**SOURCE,'id':name},issue_fetcher=None)
  self.assertTrue(any(s['id']=='repo_'+'c'*24 for s in result['sources']))
 def test_official_issue_search_rejects_unrelated_repository_results(self):
  class Opener:
   def open(self,request,timeout):return io.BytesIO(json.dumps({'incomplete_results':False,'items':[{'number':1,'html_url':'https://github.com/fixture/untrusted/issues/1','title':'fixture','body':'fixture'},{'number':2,'html_url':'https://github.com/wazuh/wazuh/issues/2','title':'decoder startup','body':'Public issue hypothesis.'}]}).encode())
  with tempfile.TemporaryDirectory() as d:r=research.github_issues(['decoder'],pathlib.Path(d),Opener())
  self.assertEqual(len(r),1);self.assertEqual(r[0]['id'],'wazuh_issue_2')
 def test_incomplete_public_search_is_not_claimed_complete(self):
  class Opener:
   def open(self,*a,**k):return io.BytesIO(b'{"incomplete_results":true,"items":[]}')
  with tempfile.TemporaryDirectory() as d,self.assertRaises(ValueError):research.github_issues(['wazuh'],pathlib.Path(d),Opener())

class AgentStateTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name)
  common.atomic(self.base/'config/adaptive.json',{'enabled':True,'steps':8,'hourly_calls':18})
  self.db=agent.connect(self.base);self.task={'id':'new-unlisted-problem','priority':'P2','last_seen':common.now(),'evidence':{'field':'fixture'},'next_action':'Investigate a novel failure.'};agent.ingest(self.db,[self.task])
 def tearDown(self):self.db.close();self.temp.cleanup()
 def row(self):return self.db.execute('SELECT * FROM cases ORDER BY created DESC').fetchone()
 def state(self):return json.loads(self.row()['state'])
 def test_expired_guidance_renews_research_and_preserves_event_history(self):
  row=self.row();state=self.state();state['problem']['cve']='CVE-2026-99999';state['observations']=[{'tool':'search_public'}]
  agent.event(self.db,row['id'],'fixture','PRIOR_HISTORY');agent.save(self.db,row['id'],state,'ADVISORY_READY')
  agent.renew_advisories(self.db,self.base,time.time())
  self.assertEqual(self.row()['status'],'RESEARCH_REQUIRED');self.assertEqual(self.state()['observations'],[])
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM events').fetchone()[0],2)
 def test_unlabelled_numeric_queue_counters_keep_the_same_case(self):
  a={**self.task,'evidence':{'queue_events_now':100,'provider_specific_measurement':3.2}}
  b={**self.task,'evidence':{'queue_events_now':120,'provider_specific_measurement':5.4}}
  self.assertEqual(agent.finding_fingerprint(a),agent.finding_fingerprint(b))
 def test_fingerprint_migration_preserves_prepared_candidate_and_case_identity(self):
  task={**self.task,'evidence':{'duplicate_groups':58,'parse_errors':0}}
  row=self.row();state=self.state();state['candidate_refs']={'C1':'decoder-fixture001'}
  with self.db:self.db.execute('UPDATE cases SET fingerprint=?,state=?,status=? WHERE id=?',(agent.finding_fingerprint(task,False),json.dumps(state),'WAITING_RESOURCES',row['id']))
  agent.ingest(self.db,[task]);self.assertEqual(self.row()['id'],row['id']);self.assertEqual(self.state()['candidate_refs'],state['candidate_refs'])
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM cases').fetchone()[0],1)
 def test_planner_upgrade_reopens_inconclusive_case_without_erasing_history(self):
  row=self.row();state=self.state();state['planner_revision']='fixture-old';state['observations']=[{'tool':'finish'}]
  agent.event(self.db,row['id'],'fixture','PRIOR_RESULT');agent.save(self.db,row['id'],state,'EVIDENCE_NEEDED',time.time()+3600)
  agent.ingest(self.db,[self.task]);self.assertEqual(self.row()['status'],'REBASE_REQUIRED');self.assertEqual(self.state()['observations'],[])
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM events').fetchone()[0],2)
 def test_unlisted_task_is_investigated_without_fixed_recipe(self):
  p=Planner([action('inspect_runtime'),action('finish',{'outcome':'EVIDENCE_NEEDED','reason':'Potrzebny dodatkowy pomiar.'})]);tools=FakeTools()
  r=agent.advance(self.db,self.row(),p,tools,self.base,2,3)
  self.assertEqual(tools.executed,['inspect_runtime','finish']);self.assertEqual(r['status'],'EVIDENCE_NEEDED');self.assertEqual(self.row()['domain'],'unknown')
 def test_failed_hypothesis_changes_next_action_and_is_remembered(self):
  p=Planner([action('inspect_decoders'),action('search_public',{'query':'wazuh decoder conflict'})]);tools=FakeTools(True)
  agent.advance(self.db,self.row(),p,tools,self.base,2,3)
  self.assertEqual(tools.executed,['inspect_decoders','search_public']);self.assertEqual(p.observations[1][0]['public_status'],'EVIDENCE_NEEDED');self.assertIn('failures',self.state())
 def test_identical_operation_is_not_reexecuted(self):
  p=Planner([action('inspect_runtime'),action('inspect_runtime')]);tools=FakeTools();agent.advance(self.db,self.row(),p,tools,self.base,2,3)
  self.assertEqual(tools.executed,['inspect_runtime']);self.assertIn('REPEATED_ACTION',self.state()['failures'])
 def test_resource_deferral_stops_cycle_and_keeps_the_test_retryable(self):
  class Deferred:
   def execute(self,a,state):raise ValueError('LAB_TEST_DEFERRED_RESOURCE_PRESSURE')
  p=Planner([action('test_candidate',{'candidate_ref':'C1'})])
  r=agent.advance(self.db,self.row(),p,Deferred(),self.base,3,4)
  self.assertEqual(r['status'],'WAITING_RESOURCES');self.assertEqual(len(p.observations),1);self.assertEqual(self.state()['performed'],[])
 def test_deferred_test_retries_without_model_calls_even_when_hourly_budget_is_full(self):
  class Deferred:
   def execute(self,a,state):raise ValueError('LAB_TEST_DEFERRED_RESOURCE_PRESSURE')
  state=self.state();state['candidate_refs']={'C1':'decoder-fixture001'};state['observations']=[{'tool':'test_candidate','args':{'candidate_ref':'C1'},'private_result':{'code':'LAB_TEST_DEFERRED_RESOURCE_PRESSURE'}}]
  agent.save(self.db,self.row()['id'],state,'WAITING_RESOURCES',0)
  with self.db:self.db.executemany('INSERT INTO calls VALUES(?,?,?)',[(time.time(),self.row()['id'],'plan')]*18)
  with patch.object(agent,'collect_tasks',return_value=[self.task]):r=agent.run(self.base,planner=Planner([]),tools=Deferred())
  self.assertEqual(r['status'],'WAITING_RESOURCES');self.assertEqual(r['calls'],0);self.assertEqual(len(self.state()['observations']),1)
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM calls').fetchone()[0],18)
 def test_model_ready_without_verified_tests_does_not_offer_execution(self):
  p=Planner([action('finish',{'outcome':'READY','reason':'Model says ready.'})]);r=agent.advance(self.db,self.row(),p,FakeTools(),self.base,1,2)
  self.assertEqual(r['status'],'EVIDENCE_NEEDED');self.assertIsNone(r['candidate_id'])
 def test_claimed_tool_pass_without_report_is_not_ready(self):
  class Tool:
   def execute(self,a,state):state['ready_candidate']='decoder-fixture001';return {'public_status':'TESTS_PASSED','public_result':{},'private_result':{'rollback_verified':True}}
  p=Planner([action('test_candidate',{'candidate_ref':'C1'})]);r=agent.advance(self.db,self.row(),p,Tool(),self.base,1,2)
  self.assertEqual(r['status'],'EVIDENCE_NEEDED')
 def test_verified_test_clears_an_earlier_resource_deferral_message(self):
  class Tool:
   def execute(self,a,state):state['ready_candidate']='decoder-fixture001';return {'public_status':'TESTS_PASSED','public_result':{},'private_result':{'rollback_verified':True}}
  state=self.state();state['needs']='Earlier resource deferral';agent.save(self.db,self.row()['id'],state,'INVESTIGATING')
  with patch.object(agent,'ready_verified',return_value=True):r=agent.advance(self.db,self.row(),Planner([action('test_candidate',{'candidate_ref':'C1'})]),Tool(),self.base,1,2)
  self.assertEqual(r['status'],'READY');self.assertNotIn('needs',self.state())
 def test_failed_rollback_stops_case(self):
  class Tool:
   def execute(self,a,state):return {'public_status':'TESTS_FAILED','public_result':{},'private_result':{'rollback_verified':False,'error':'FIXTURE_FAILURE'}}
  r=agent.advance(self.db,self.row(),Planner([action('test_candidate',{'candidate_ref':'C1'})]),Tool(),self.base,1,2)
  self.assertEqual(r['status'],'RECOVERY_REVIEW')
 def test_intent_persists_before_interrupted_tool(self):
  class Crash:
   def execute(self,*args):raise KeyboardInterrupt()
  with self.assertRaises(KeyboardInterrupt):agent.advance(self.db,self.row(),Planner([action('inspect_runtime')]),Crash(),self.base,1,2)
  self.assertEqual(self.row()['status'],'RUNNING_TOOL');self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events WHERE stage='intent'").fetchone()[0],1)
 def test_reserved_calls_count_even_model_timeout(self):
  r=agent.advance(self.db,self.row(),Planner([RuntimeError('AI_NETWORK_TIMEOUT')]),FakeTools(),self.base,1,2)
  self.assertEqual(r['status'],'WAITING_MODEL');self.assertEqual(self.db.execute('SELECT COUNT(*) FROM calls').fetchone()[0],1)
 def test_invalid_model_action_can_be_corrected_without_execution(self):
  p=Planner([action('run_shell',{'command':'fixture'}),action('inspect_runtime')]);tools=FakeTools();agent.advance(self.db,self.row(),p,tools,self.base,2,3)
  self.assertEqual(tools.executed,['inspect_runtime']);self.assertIn('INVALID_ACTION',self.state()['failures'])
 def test_fluctuating_measurements_do_not_create_new_cases(self):
  a={**self.task,'evidence':{'detail':{'count':4,'iowait_percent':20,'time':'fixture'},'field':'x'}};b={**a,'evidence':{'detail':{'count':999,'iowait_percent':70,'time':'later'},'field':'x'}}
  self.assertEqual(agent.finding_fingerprint(a),agent.finding_fingerprint(b))
  b['evidence']['field']='y';self.assertNotEqual(agent.finding_fingerprint(a),agent.finding_fingerprint(b))
 def test_hourly_budget_prevents_model_call(self):
  with self.db:self.db.executemany('INSERT INTO calls VALUES(?,?,?)',[(time.time(),self.row()['id'],'plan')]*18)
  with patch.object(agent,'collect_tasks',return_value=[self.task]):r=agent.run(self.base,planner=Planner([]),tools=FakeTools())
  self.assertEqual(r['status'],'HOURLY_BUDGET_PAUSED')
 def test_own_flock_does_not_deadlock_cycle(self):
  with patch.object(agent,'collect_tasks',return_value=[self.task]):r=agent.run(self.base,planner=Planner([action('finish',{'outcome':'EVIDENCE_NEEDED','reason':'fixture evidence required'})]),tools=FakeTools(),max_steps=1)
  self.assertEqual(r['status'],'EVIDENCE_NEEDED')
 def test_old_unobserved_case_is_not_investigated_or_marked_resolved(self):
  state=self.state();state['last_observed']=time.time()-5*3600;agent.save(self.db,self.row()['id'],state,'INVESTIGATING')
  with patch.object(agent,'collect_tasks',return_value=[]):r=agent.run(self.base,planner=Planner([]),tools=FakeTools())
  self.assertEqual(r['status'],'IDLE');self.assertEqual(self.row()['status'],'NOT_OBSERVED')
 def test_shutdown_recovery_never_blindly_retries_operation(self):
  agent.save(self.db,self.row()['id'],self.state(),'RUNNING_TOOL',0)
  with patch.object(agent,'collect_tasks',return_value=[]):r=agent.run(self.base,planner=Planner([]),tools=FakeTools())
  self.assertEqual(r['status'],'IDLE');self.assertEqual(self.row()['status'],'RECOVERY_REVIEW')

if __name__=='__main__':unittest.main()
