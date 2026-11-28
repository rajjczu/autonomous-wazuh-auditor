"""One human callback must reach the real dispatcher with every binding intact."""
import base64,json,pathlib,sys,tempfile,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import approval_engine as approval
import production_workflow as flow
import deployment_engine as engine
import single_action as action
import operator_flow

class SingleActionTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name);(self.base/'reports').mkdir()
  self.cid='decoder-fixture001';self.rel='etc/decoders/local_decoder.xml'
  self.manifest={'id':self.cid,'type':'decoder','changes':[{'path':self.rel,'base_sha256':common.sha(b'base'),'new_sha256':common.sha(b'new')}]}
  self.report={'status':'TESTED_PENDING_HUMAN_REVIEW','finished':common.now(),'rollback_verified':True}
  self.cfg={'chat_id':123,'approver_ids':[123],'bot_uid':42};self.calls=[]
  self.checked=patch.object(approval,'checked_candidate',return_value=(self.base,self.manifest,self.report));self.checked.start()
 def tearDown(self):self.checked.stop();self.temp.cleanup()
 def send(self,method,payload):
  self.calls.append((method,payload));return {'message_id':99,'chat':{'id':123}}
 def offer(self):
  result=action.offer(self.cid,self.base,self.cfg,self.send)
  with action.connect(self.base) as db:self.row=dict(db.execute('SELECT * FROM production_requests WHERE id=?',(result['request_id'],)).fetchone())
  return result
 def click(self,actor=123,message=99,choice='y'):
  return {'callback_query':{'id':'direct-fixture-'+choice,'from':{'id':actor},'data':'wr:'+choice+':'+self.row['nonce'],'message':{'message_id':message,'chat':{'id':123}}}}
 def test_no_approval_before_click_and_buttons_bound_after_commit(self):
  self.offer()
  self.assertNotIn('reply_markup',self.calls[0][1]);self.assertEqual(self.calls[1][0],'editMessageReplyMarkup')
  with approval.connect(self.base) as db:self.assertEqual(db.execute('SELECT status FROM approvals').fetchone()[0],'PENDING')
  text=self.calls[0][1]['text'];self.assertIn('restart Wazuh Manager',text);self.assertIn('30 minut',text)
 def test_wrong_sender_or_message_cannot_execute(self):
  self.offer()
  for event in (self.click(actor=999),self.click(message=100)):
   with self.assertRaises(ValueError):action.handle_update(event,self.base,self.cfg)
  self.assertEqual(flow.run_once(self.base,send=self.send)['status'],'IDLE')
 def test_report_change_rejects_single_consent(self):
  self.offer();self.report['changed']=True
  with self.assertRaises(ValueError):action.handle_update(self.click(),self.base,self.cfg)
 def test_single_click_queues_executes_and_consumes_once(self):
  self.offer();queued=action.handle_update(self.click(),self.base,self.cfg);self.assertEqual(queued['status'],'PRODUCTION_QUEUED')
  def deploy(cid,base,release_path):
   release=common.read_json(release_path);flow.validate_binding(release,base)
   approval.consume(cid,common.manifest_hash(self.manifest),common.sha(common.canonical(self.report)),base,nonce=release['proposal_nonce'],production_request_id=release['production_request_id'])
   root=base/'wazuh';target=root/self.rel;target.parent.mkdir(parents=True);target.write_bytes(b'base')
   result=engine.apply_files(self.manifest,{self.rel:base64.b64encode(b'new').decode()},base/'database/deployments/deploy-fixture.json',base/'backup',root,validate=lambda r:None,restart=lambda:None,health=lambda:None,context=release)
   return {**result,'deployment_id':'deploy-fixture'}
  result=flow.run_once(self.base,deploy,self.send,self.base/'run');self.assertEqual(result['status'],'DEPLOYED');self.assertEqual((self.base/'wazuh'/self.rel).read_bytes(),b'new')
  with self.assertRaises(ValueError):action.handle_update(self.click(),self.base,self.cfg)
  self.assertEqual(flow.run_once(self.base,deploy,self.send,self.base/'run')['status'],'IDLE')
 def test_blocked_change_never_appears_as_actionable(self):
  common.atomic(self.base/'reports/production-workflow-preflight-latest.json',{'readiness':'BLOCKED','mitre_blocker':True})
  self.assertEqual(action.ready(self.base),[]);self.assertEqual(action.offer(self.cid,self.base,self.cfg,self.send)['status'],'NOT_EXECUTABLE');self.assertFalse(self.calls)
 def test_expired_button_cannot_queue(self):
  self.offer()
  with action.connect(self.base) as db:db.execute('UPDATE production_requests SET expires=?',(time.time()-1,))
  with self.assertRaises(ValueError):action.handle_update(self.click(),self.base,self.cfg)
 def test_rejection_never_starts_worker(self):
  self.offer();action.handle_update(self.click(choice='n'),self.base,self.cfg)
  self.assertEqual(flow.run_once(self.base,send=self.send)['status'],'IDLE')
 def test_brief_contains_no_action_button_or_approval_prompt(self):
  common.atomic(self.base/'reports/decoder-intelligence-latest.json',{'duplicates':[{'sha256':'x'}]})
  text=operator_flow.details(self.base);self.assertIn('PROBLEM:',text);self.assertIn('WPŁYW:',text);self.assertIn('PROPOZYCJA ROZWIĄZANIA:',text)
  self.assertNotIn('/produkcja',text)

 def test_wrong_actor_or_message_cannot_approve(self):
  self.offer()
  for actor,message in ((999,99),(123,900)):
   cb=self.click();cb['callback_query']['from']['id']=actor;cb['callback_query']['message']['message_id']=message
   with self.assertRaises(ValueError):action.handle_update(cb,self.base,self.cfg)
 def test_changed_report_cannot_approve(self):
  self.offer();self.report['changed']=True
  with self.assertRaises(ValueError):action.handle_update(self.click(),self.base,self.cfg)
 def test_unverified_send_never_exposes_button(self):
  methods=[]
  def bad(method,payload):methods.append(method);return {'message_id':99,'chat':{'id':999}}
  with self.assertRaises(ValueError):action.offer(self.cid,self.base,self.cfg,bad)
  self.assertEqual(methods,['sendMessage'])
 def test_binding_is_committed_before_button(self):
  def checked(method,payload):
   if method=='editMessageReplyMarkup':
    with action.connect(self.base) as db:
     r=db.execute('SELECT p.status,p.message_id,a.status,a.message_id FROM production_requests p JOIN approvals a ON a.nonce=p.proposal_nonce').fetchone()
    self.assertEqual(tuple(r),('PENDING',99,'PENDING',99))
   return self.send(method,payload)
  action.offer(self.cid,self.base,self.cfg,checked)

 def test_changed_production_baseline_is_excluded_and_explained(self):
  folder=self.base/'proposals/candidates'/self.cid;folder.mkdir(parents=True)
  common.atomic(folder/'state.json',{'status':'TESTED_PENDING_HUMAN_REVIEW'})
  with patch.object(action,'blocker',return_value=None),patch.object(approval,'checked_candidate',side_effect=RuntimeError('PRODUCTION_BASELINE_CHANGED')):
   result=action.review(self.base,self.cfg,self.send)
  self.assertEqual(result['offered'],0);self.assertIn('Stan bazowy Wazuh zmienił się',result['status']);self.assertFalse(self.calls)

class BlockerExplanationTests(unittest.TestCase):
 def test_only_actual_failure_is_shown_with_resource_numbers(self):
  with tempfile.TemporaryDirectory() as directory:
   base=pathlib.Path(directory)
   common.atomic(base/'reports/production-workflow-preflight-latest.json',{'readiness':'BLOCKED','mitre_blocker':False,'checks':{'resources':{'status':'FAIL','result':{'iowait_percent':65,'memory_available_percent':50}},'mitre_runtime':{'status':'PASS'}}})
   with patch.object(flow,'enabled',return_value=True):
    result=action.review(base,{'chat_id':123},send=lambda *args:None)
   self.assertEqual(result['offered'],0);self.assertIn('65%',result['status']);self.assertIn('30%',result['status']);self.assertNotIn('odczyt MITRE',result['status'])


class OperatorButtonsTests(unittest.TestCase):
 def test_buttons_route_to_distinct_views_in_each_channel(self):
  import auditor_bot
  for channel in ('technical',):
   requests=[]
   class API:
    def call(self,method,payload):return {'message_id':1,'chat':{'id':123}}
   def rpc(request):requests.append(request);return {'status':'fixture','text':'fixture'}
   bot=auditor_bot.Bot('FIXTURE',123,API(),rpc=rpc,channel=channel)
   for text in ('Problemy','Propozycje'):
    bot.handle({'message':{'from':{'id':123},'chat':{'id':123,'type':'private'},'text':text}})
   self.assertEqual(requests,[{'query':'problems','channel':channel},{'query':'review_offers','channel':channel}])
 def test_problems_do_not_offer_or_approve_changes(self):
  with tempfile.TemporaryDirectory() as folder:
   base=pathlib.Path(folder);(base/'reports').mkdir()
   common.atomic(base/'reports/decoder-intelligence-latest.json',{'duplicates':[{'sha256':'fixture'}]})
   text=operator_flow.details(base)
   self.assertIn('PROBLEM:',text);self.assertIn('WPŁYW:',text);self.assertIn('PROPOZYCJA ROZWIĄZANIA:',text)
   self.assertFalse((base/'database/approvals.db').exists())
if __name__=='__main__':unittest.main()


class ChannelSeparationTests(unittest.TestCase):
 def test_alert_receiver_never_opens_problem_or_proposal_views(self):
  import auditor_bot
  requests=[]
  class API:
   def call(self,*a):raise AssertionError('Information channel has no interactive replies')
  bot=auditor_bot.Bot('FIXTURE',123,API(),rpc=lambda r:requests.append(r),channel='alerts')
  for text in ('/help','Problemy','Propozycje','/podatnosci'):
   result=bot.handle({'message':{'from':{'id':123},'chat':{'id':123,'type':'private'},'text':text}})
   self.assertEqual(result['status'],'INFORMATION_CHANNEL_ONLY')
  self.assertFalse(requests)
 def test_alert_digest_has_vulnerabilities_and_no_operations(self):
  import security_digest
  with tempfile.TemporaryDirectory() as folder:
   base=pathlib.Path(folder);(base/'reports').mkdir()
   common.atomic(base/'reports/vulnerabilities-latest.json',{'total_package_findings':5,'distinct_cves':2,'severity':{'High':5},'time':'fixture'})
   text='\n'.join(security_digest.brief(base,query_alerts=False))
   self.assertIn('PODATNOŚCI',text);self.assertNotIn('Powielone dekodery',text);self.assertNotIn('Zatwierdź',text);self.assertNotIn('Propozycje —',text)
 def test_operations_brief_has_no_vulnerability_alert_digest(self):
  with tempfile.TemporaryDirectory() as folder:
   base=pathlib.Path(folder);(base/'reports').mkdir()
   common.atomic(base/'reports/vulnerabilities-latest.json',{'total_package_findings':5,'distinct_cves':2,'severity':{'High':5}})
   self.assertNotIn('Podatności przypisane hostom',operator_flow.details(base))

class ScheduledBriefTests(unittest.TestCase):
 def test_one_brief_per_channel_without_buttons_or_auto_proposals(self):
  import telegram_reports as reports
  import auditor_status
  with tempfile.TemporaryDirectory() as folder:
   base=pathlib.Path(folder);(base/'reports').mkdir();calls=[];alerts=[]
   view=auditor_status.build_status(base)
   with patch.object(reports,'build_status',return_value=view),patch('security_digest.brief',return_value=['ALERTY I PODATNOŚCI']):
    result=reports.run('daily',base,lambda text:calls.append(text) or len(calls),lambda text:alerts.append(text) or len(alerts))
    again=reports.run('daily',base,lambda text:calls.append(text) or len(calls),lambda text:alerts.append(text) or len(alerts))
   self.assertEqual(result['status'],'SENT');self.assertEqual(result['alert_channel_status'],'SENT');self.assertEqual(again['status'],'ALREADY_SENT_OR_RESERVED')
   self.assertEqual(len(calls),1);self.assertEqual(len(alerts),1)
   with flow.connect(base) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM production_requests').fetchone()[0],0)
