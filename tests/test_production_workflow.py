"""Production consent boundaries; all writes use isolated synthetic fixtures."""
import base64,json,pathlib,sys,tempfile,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import approval_engine as approval
import approval_gateway as gateway
import production_workflow as flow
import deployment_engine as engine
import auditor_bot as bot
import deployment_checks as checks

class ProductionTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name)
  self.cid='decoder-fixture001';self.rel='etc/decoders/local_decoder.xml'
  self.manifest={'id':self.cid,'changes':[{'path':self.rel,'base_sha256':common.sha(b'base'),'new_sha256':common.sha(b'new')}]}
  self.report={'status':'TESTED_PENDING_HUMAN_REVIEW','finished':common.now(),'rollback_verified':True}
  self.cfg={'chat_id':123,'approver_ids':[123],'bot_uid':42};self.calls=[]
  self.checked=patch.object(approval,'checked_candidate',return_value=(self.base,self.manifest,self.report));self.checked.start()
  approval.offer(self.cid,self.base,send=lambda m,p:{'message_id':42},configured=self.cfg)
  with approval.connect(self.base) as db:self.proposal=db.execute('SELECT nonce FROM approvals').fetchone()[0]
  approval.handle_update({'callback_query':{'id':'proposal-fixture','from':{'id':123},'data':'wa:a:'+self.proposal,'message':{'message_id':42,'chat':{'id':123}}}},self.base,self.cfg)
 def tearDown(self):self.checked.stop();self.temp.cleanup()
 def send(self,method,payload):
  self.calls.append((method,payload))
  if method=='sendMessage':return {'message_id':99,'chat':{'id':123}}
  return True
 def offer(self):
  result=flow.offer(self.cid,self.base,self.cfg,self.send)
  with flow.connect(self.base) as db:self.request=dict(db.execute('SELECT * FROM production_requests WHERE id=?',(result['request_id'],)).fetchone())
  return result
 def click(self,**kwargs):
  return {'callback_query':{'id':kwargs.get('callback','production-fixture'),'from':{'id':kwargs.get('actor',123)},'data':'wd:'+kwargs.get('action','y')+':'+self.request['nonce'],'message':{'message_id':kwargs.get('message',99),'chat':{'id':kwargs.get('chat',123)}}}}
 def queue(self):self.offer();return flow.handle_update(self.click(),self.base,self.cfg)
 def state(self):
  with flow.connect(self.base) as db:return dict(db.execute('SELECT * FROM production_requests WHERE id=?',(self.request['id'],)).fetchone())
 def run_job(self,deployer):return flow.run_once(self.base,deployer,self.send,self.base/'run')
 def consume(self,release):
  return approval.consume(self.cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),self.base,nonce=release['proposal_nonce'],production_request_id=release['production_request_id'])
 def successful_deployer(self,cid,base,release_path):
  release=common.read_json(release_path);flow.validate_binding(release,self.base);self.consume(release)
  root=self.base/'wazuh';target=root/self.rel;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'base')
  result=engine.apply_files(self.manifest,{self.rel:base64.b64encode(b'new').decode()},self.base/'database/deployments/deploy-fixture.json',self.base/'backup',root,validate=lambda r:None,restart=lambda:None,health=lambda:None,context=release)
  return {**result,'deployment_id':'deploy-fixture'}
 def test_old_proposal_approval_never_starts_production(self):
  def forbidden(*a,**k):raise AssertionError('Production must not start')
  self.assertEqual(self.run_job(forbidden)['status'],'IDLE');self.assertFalse(self.calls)
 def test_offer_is_bound_before_actionable_buttons_are_sent(self):
  def sender(method,payload):
   if method=='sendMessage':self.assertNotIn('reply_markup',payload)
   if method=='editMessageReplyMarkup':
    with flow.connect(self.base) as db:
     row=db.execute('SELECT * FROM production_requests').fetchone();self.assertEqual(row['status'],'PENDING');self.assertEqual(row['message_id'],99)
   return self.send(method,payload)
  flow.offer(self.cid,self.base,self.cfg,sender)
  text=self.calls[0][1]['text'];self.assertIn('URUCHOMI',text);self.assertIn('restart Wazuh Manager',text);self.assertIn('30 minut',text)
 def test_duplicate_offer_never_sends_second_button(self):
  self.offer();before=len(self.calls);self.assertTrue(flow.offer(self.cid,self.base,self.cfg,self.send)['already_offered']);self.assertEqual(len(self.calls),before)
 def test_unverified_send_does_not_activate_buttons_or_queue(self):
  methods=[]
  def unverified(method,payload):methods.append(method);return {'message_id':99,'chat':{'id':999}}
  with self.assertRaisesRegex(ValueError,'TELEGRAM_RESPONSE'):flow.offer(self.cid,self.base,self.cfg,unverified)
  self.assertEqual(methods,['sendMessage'])
  with flow.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM production_requests').fetchone()[0],'SEND_UNCERTAIN')
 def test_offer_discloses_known_production_blocker_without_bypassing_it(self):
  common.atomic(self.base/'reports/production-workflow-preflight-latest.json',{'readiness':'BLOCKED','mitre_blocker':True})
  self.offer();text=self.calls[0][1]['text'];self.assertIn('błędy odczytu technik MITRE',text);self.assertIn('nie omija',text);self.assertEqual(self.state()['status'],'PENDING')
  self.assertEqual(flow.view(self.base)['readiness'],'BLOCKED');self.assertTrue(flow.view(self.base)['mitre_blocker'])
 def test_disabled_workflow_cannot_offer_queue_or_dispatch(self):
  with patch.object(flow,'enabled',return_value=False):
   with self.assertRaisesRegex(ValueError,'DISABLED'):self.offer()
   with self.assertRaisesRegex(ValueError,'DISABLED'):flow.handle_update({},self.base,self.cfg)
   self.assertEqual(self.run_job(lambda *a:None)['status'],'DISABLED')
 def test_actor_chat_message_and_nonce_are_bound(self):
  self.offer()
  for update in (self.click(actor=999),self.click(chat=999),self.click(message=1)):
   with self.assertRaises(ValueError):flow.handle_update(update,self.base,self.cfg)
  self.assertEqual(self.state()['status'],'PENDING')
 def test_malformed_callback_is_rejected(self):
  for update in ({},{'callback_query':{'data':123,'message':{}}},{'callback_query':None}):
   with self.assertRaises(ValueError):flow.handle_update(update,self.base,self.cfg)
 def test_expired_offer_cannot_queue(self):
  self.offer()
  with flow.connect(self.base) as db:db.execute('UPDATE production_requests SET expires=?',(time.time()-1,))
  with self.assertRaisesRegex(ValueError,'EXPIRED'):flow.handle_update(self.click(),self.base,self.cfg)
 def test_report_drift_cannot_queue(self):
  self.offer();self.report['changed']=True
  with self.assertRaises(ValueError):flow.handle_update(self.click(),self.base,self.cfg)
  self.assertEqual(self.state()['status'],'PENDING')
 def test_consumed_or_rejected_proposal_cannot_offer(self):
  with approval.connect(self.base) as db:db.execute("UPDATE approvals SET status='REJECTED'")
  with self.assertRaisesRegex(ValueError,'PROPOSAL_APPROVAL_REQUIRED'):self.offer()
 def test_repeated_or_opposite_click_cannot_replace_queue(self):
  self.queue()
  for action in ('y','n'):
   with self.assertRaisesRegex(ValueError,'ALREADY_DECIDED'):flow.handle_update(self.click(action=action),self.base,self.cfg)
  self.assertEqual(self.state()['status'],'QUEUED')
 def test_cancellation_does_not_consume_proposal_or_run(self):
  self.offer();flow.handle_update(self.click(action='n'),self.base,self.cfg)
  self.assertEqual(self.run_job(lambda *a:None)['status'],'IDLE');self.assertEqual(self.state()['status'],'CANCELLED')
  with approval.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM approvals').fetchone()[0],'APPROVED')
 def test_queue_consume_apply_notify_and_replay_are_integrated(self):
  self.queue();result=self.run_job(self.successful_deployer)
  self.assertEqual(result['status'],'DEPLOYED');self.assertEqual(result['deployment_id'],'deploy-fixture');self.assertEqual((self.base/'wazuh'/self.rel).read_bytes(),b'new')
  self.assertEqual(self.state()['notification_status'],'SENT');self.assertFalse(list((self.base/'run').glob('*.json')))
  self.assertEqual(self.run_job(lambda *a:None)['status'],'IDLE')
  with approval.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM approvals').fetchone()[0],'CONSUMED')
 def test_preflight_failure_blocks_without_consuming_or_writing(self):
  self.queue()
  def blocked(*a,**k):raise ValueError('RESOURCES_OUTSIDE_WINDOW_POLICY')
  result=self.run_job(blocked);self.assertEqual(result['status'],'BLOCKED');self.assertFalse((self.base/'wazuh').exists())
  with approval.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM approvals').fetchone()[0],'APPROVED')
  self.assertTrue(any('Dysk jest przeciążony' in p.get('text','') for m,p in self.calls))
 def test_busy_lock_waits_with_unchanged_window_and_without_consumption(self):
  self.queue();end=self.state()['window_end']
  def busy(*a,**k):raise BlockingIOError()
  self.assertEqual(self.run_job(busy)['status'],'QUEUED');self.assertEqual(self.state()['window_end'],end)
  with approval.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM approvals').fetchone()[0],'APPROVED')
  self.assertEqual(self.run_job(self.successful_deployer)['status'],'DEPLOYED')
 def test_expired_execution_window_never_calls_deployer(self):
  self.queue()
  with flow.connect(self.base) as db:db.execute('UPDATE production_requests SET window_end=?',(time.time()-1,))
  self.assertEqual(self.run_job(lambda *a:(_ for _ in ()).throw(AssertionError()))['status'],'EXPIRED')
 def test_candidate_change_after_click_blocks_worker(self):
  self.queue();self.manifest['changed']=True
  self.assertEqual(self.run_job(lambda *a:None)['status'],'BLOCKED')
 def test_missing_atomic_consumption_cannot_claim_success(self):
  self.queue();result=self.run_job(lambda *a,**k:{'phase':'DEPLOYED'})
  self.assertEqual(result['status'],'RECOVERY_REQUIRED');self.assertEqual(result['error_code'],'DEPLOYMENT_CONSUMPTION_NOT_PROVEN')
 def test_failure_after_consumption_requires_recovery_and_never_retries(self):
  self.queue()
  def crash(cid,base,release_path):self.consume(common.read_json(release_path));raise RuntimeError('UNCONFIRMED_FAILURE')
  self.assertEqual(self.run_job(crash)['status'],'RECOVERY_REQUIRED')
  self.assertEqual(self.run_job(lambda *a:None)['status'],'RECOVERY_REQUIRED')
  with self.assertRaisesRegex(ValueError,'MANUAL_RECOVERY_REQUIRED'):self.offer()
 def test_verified_rollback_is_reported(self):
  self.queue()
  def rollback(cid,base,release_path):
   release=common.read_json(release_path);self.consume(release)
   common.atomic(self.base/'database/deployments/deploy-fixture.json',{'phase':'ROLLED_BACK','production_request_id':release['production_request_id']})
   raise RuntimeError('CONFIGURATION_INVALID_OR_WARNING')
  self.assertEqual(self.run_job(rollback)['status'],'ROLLED_BACK')
 def test_process_loss_is_not_retried(self):
  self.queue()
  def process_loss(*a,**k):raise KeyboardInterrupt()
  with self.assertRaises(KeyboardInterrupt):self.run_job(process_loss)
  self.assertEqual(self.state()['status'],'RUNNING');self.assertEqual(self.run_job(lambda *a:None)['status'],'RECOVERY_REQUIRED')
 def test_notification_failure_preserves_deployed_state(self):
  self.queue()
  def failure(*a,**k):raise TimeoutError()
  result=flow.run_once(self.base,self.successful_deployer,failure,self.base/'run')
  self.assertEqual(result['status'],'DEPLOYED');self.assertEqual(self.state()['notification_status'],'SEND_UNCERTAIN')
 def test_committed_result_without_send_is_delivered_after_restart_once(self):
  self.queue();self.run_job(self.successful_deployer)
  with flow.connect(self.base) as db:db.execute('UPDATE production_requests SET notification_status=NULL')
  before=len(self.calls);self.assertEqual(self.run_job(lambda *a:None)['status'],'IDLE');self.assertEqual(len(self.calls),before+1)
  self.assertEqual(self.run_job(lambda *a:None)['status'],'IDLE');self.assertEqual(len(self.calls),before+1)
 def test_view_contains_no_callback_nonce_or_private_actor(self):
  self.offer();view=flow.view(self.base)
  self.assertFalse({'nonce','proposal_nonce','actor','chat_id','message_id'} & set(view['requests'][0]))
 def test_wrong_proposal_nonce_cannot_be_consumed(self):
  self.queue()
  with flow.connect(self.base) as db:db.execute("UPDATE production_requests SET status='RUNNING'")
  with self.assertRaises(ValueError):approval.consume(self.cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),self.base,nonce='b'*24,production_request_id=self.request['id'])
 def test_worker_lock_prevents_concurrent_deployment(self):
  self.queue()
  with common.locked(self.base/'database/production-worker.lock'):
   with self.assertRaises(BlockingIOError):self.run_job(lambda *a:None)

class BotProductionTests(unittest.TestCase):
 def test_production_callback_is_forwarded_and_permanently_confirmed(self):
  calls=[];requests=[]
  class API:
   def call(self,m,p):calls.append((m,p));return {'message_id':1,'chat':{'id':123}} if m=='sendMessage' else True
  def rpc(value):requests.append(value);return gateway.decision_response({'status':'PRODUCTION_QUEUED','id':'decoder-fixture001','request_id':'production-fixture','window_end':time.time()+1800})
  instance=bot.Bot('FIXTURE',123,API(),rpc=rpc)
  result=instance.handle({'callback_query':{'id':'fixture','from':{'id':123},'data':'wr:y:'+'a'*24,'message':{'message_id':42,'chat':{'id':123}}}})
  self.assertEqual(result['status'],'PRODUCTION_QUEUED');self.assertTrue(requests);self.assertIn('POTWIERDZENIE ZGODY PRODUKCYJNEJ',calls[1][1]['text'])
 def test_production_command_requests_offer_from_gateway(self):
  calls=[]
  class API:
   def call(self,m,p):return {'message_id':1,'chat':{'id':123}}
  def rpc(value):calls.append(value);return {'status':'PRODUCTION_PENDING'}
  instance=bot.Bot('FIXTURE',123,API(),read_status=lambda:(_ for _ in ()).throw(AssertionError()),rpc=rpc)
  instance.handle({'message':{'from':{'id':123},'chat':{'id':123},'text':'/produkcja'}})
  self.assertEqual(calls,[{'query':'review_offers','channel':'technical'}])
 def test_gateway_production_offer_keeps_uid_boundary(self):
  class Connection:
   def settimeout(self,n):pass
   def recv(self,n):return b'{"query":"production_offer"}\n'
  with patch('single_action.review',return_value={'status':'PRODUCTION_PENDING'}) as offer:
   with self.assertRaises(ValueError):gateway.handle(Connection(),999,{'bot_uid':42})
   offer.assert_not_called();self.assertEqual(gateway.handle(Connection(),42,{'bot_uid':42})['status'],'PRODUCTION_PENDING')

class ReadinessTests(unittest.TestCase):
 def test_transient_startup_failure_requires_later_full_pass(self):
  states=iter(['REVIEW','PASS'])
  def case(*a,**k):return {'name':'fixture','status':next(states),'warnings':[]}
  with patch.object(checks.detection_lab,'CASES',[1]),patch.object(checks.detection_lab,'correlation_cases',return_value=[2]*6),patch.object(checks.detection_lab,'run_case',side_effect=case),patch.object(checks.detection_lab,'run_sequence',return_value={'name':'fixture','status':'PASS','warnings':[]}):
   result=checks.run(pause=0);self.assertEqual(len(result['attempts']),2);self.assertEqual(result['passed'],7)
 def test_persistent_warning_or_missing_case_blocks_readiness(self):
  for warning in ([],['fixture warning']):
   with patch.object(checks.detection_lab,'CASES',[1]),patch.object(checks.detection_lab,'correlation_cases',return_value=[]),patch.object(checks.detection_lab,'run_case',return_value={'name':'fixture','status':'PASS','warnings':warning}):
    with self.assertRaisesRegex(RuntimeError,'DETECTION_CHECKS_FAILED'):checks.run(pause=0)
 def test_failed_post_restart_detection_rolls_back_files(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp);rel='etc/rules/local_rules.xml';path=root/rel;path.parent.mkdir(parents=True);path.write_bytes(b'old');calls=[]
   manifest={'id':'rule-fixture001','changes':[{'path':rel,'base_sha256':common.sha(b'old'),'new_sha256':common.sha(b'new')}]}
   def health():
    calls.append(1)
    if len(calls)==1:raise RuntimeError('POST_RESTART_DETECTION_CHECKS_FAILED')
    return {'detections':{'status':'PASS','passed':7}}
   journal=root/'journal.json'
   with self.assertRaises(RuntimeError):engine.apply_files(manifest,{rel:base64.b64encode(b'new').decode()},journal,root/'backup',root,validate=lambda r:None,restart=lambda:None,health=health)
   self.assertEqual(path.read_bytes(),b'old');self.assertEqual(common.read_json(journal)['rollback_checks']['detections']['passed'],7)

if __name__=='__main__':unittest.main()
