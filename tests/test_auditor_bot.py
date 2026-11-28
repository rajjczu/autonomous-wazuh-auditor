import json,pathlib,sys,tempfile,time,threading,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_bot as bot
import approval_engine,approval_gateway

class FakeTelegram:
 def __init__(self):self.calls=[]
 def call(self,method,payload):
  self.calls.append((method,payload))
  return {'message_id':100+len(self.calls),'chat':{'id':123}} if method=='sendMessage' else True

class BotTests(unittest.TestCase):
 def setUp(self):
  self.api=FakeTelegram();self.rpc=[]
  def rpc(value):self.rpc.append(value);return {'decision_status':'APPROVED','status':'Zaakceptowano wersję.','id':'decoder-fixture001','manifest_sha256':'a'*64}
  self.bot=bot.Bot('FAKE_SECRET',123,api=self.api,read_status=lambda:{},rpc=rpc)
 def message(self,text,actor=123):return {'message':{'from':{'id':actor},'chat':{'id':123,'type':'private'},'text':text}}
 def callback(self,data='wr:y:'+'a'*24,actor=123):return {'callback_query':{'id':'fixture-callback','from':{'id':actor},'data':data,'message':{'message_id':42,'chat':{'id':123,'type':'private'},'text':'Wersja: decoder-fixture001'}}}
 def test_help_explains_single_consent_and_offers_problem_buttons(self):
  result=self.bot.handle(self.message('/help'))
  self.assertEqual(result['status'],'HELP_SENT');payload=self.api.calls[0][1]
  self.assertIn(['Problemy','Propozycje'],payload['reply_markup']['keyboard']);self.assertIn('Zatwierdź i wykonaj',payload['text']);self.assertNotIn('osobnej zgody',payload['text']);self.assertFalse(self.rpc)
 def test_unauthorized_sender_cannot_read_or_approve(self):
  self.bot.handle(self.message('/status',999));self.bot.handle(self.callback(actor=999))
  self.assertFalse(self.api.calls);self.assertFalse(self.rpc)
 def test_legacy_commands_and_buttons_never_reach_gateway(self):
  for text in ('/block 203.0.113.1','/ssh','/terminal','/pve','/vpn'):
   self.assertEqual(self.bot.handle(self.message(text))['status'],'UNKNOWN_COMMAND')
  self.assertEqual(self.bot.handle(self.callback('pve_select:100'))['status'],'LEGACY_BUTTON_DISABLED');self.assertFalse(self.rpc)
 def test_callback_acknowledges_early_and_sends_permanent_confirmation(self):
  result=self.bot.handle(self.callback())
  self.assertEqual(result['status'],'APPROVED');self.assertEqual(self.api.calls[0][0],'answerCallbackQuery')
  messages=[p['text'] for method,p in self.api.calls if method=='sendMessage']
  self.assertTrue(any('POTWIERDZENIE ZAPISANIA DECYZJI' in text and 'ZAAKCEPTOWANO' in text for text in messages))
  self.assertEqual(self.api.calls[-1][0],'editMessageReplyMarkup');self.assertEqual(self.api.calls[-1][1]['reply_markup'],{'inline_keyboard':[]})
  self.assertEqual(self.rpc[0]['callback_query']['message']['message_id'],42)
 def test_repeat_is_reported_as_already_recorded(self):
  self.bot.rpc=lambda request:{'decision_status':'APPROVED','status':'Zgoda jest już zapisana.','already_recorded':True}
  self.bot.handle(self.callback());messages=[p['text'] for method,p in self.api.calls if method=='sendMessage']
  self.assertIn('DECYZJA JEST JUŻ ZAPISANA',messages[0]);self.assertIn('decoder-fixture001',messages[0])
 def test_gateway_timeout_does_not_claim_rejection(self):
  def failure(request):raise TimeoutError()
  self.bot.rpc=failure;self.bot.handle(self.callback())
  texts=[p['text'] for method,p in self.api.calls if method=='sendMessage']
  self.assertIn('Nie oznacza to odrzucenia',texts[0]);self.assertNotIn('ODRZUCONO',texts[0])
 def test_delivery_failure_does_not_replace_known_approval_with_unknown(self):
  original=self.api.call
  def failure(method,payload):
   if method=='sendMessage':raise bot.APIError('SEND_NOT_VERIFIED')
   return original(method,payload)
  self.api.call=failure
  with self.assertRaises(bot.APIError):self.bot.handle(self.callback())
  self.assertEqual(len(self.rpc),1)
 def test_decision_command_uses_authoritative_socket(self):
  self.bot.rpc=lambda payload:{'status':'DECISIONS','decisions':[{'candidate_id':'decoder-fixture001','manifest_sha256':'a'*64,'status':'APPROVED','expires':time.time()+600,'decision_time':time.time(),'expired':False}]}
  self.bot.handle(self.message('/decyzja'));self.assertIn('ZAAKCEPTOWANO',self.api.calls[0][1]['text'])
 def test_malformed_updates_are_ignored(self):
  for value in (None,{}, {'message':None},{'callback_query':{'message':None}}):
   self.assertIn(self.bot.handle(value)['status'],('IGNORED_INVALID','IGNORED_UNAUTHORIZED'))
 def test_no_host_control_imports_and_no_unsafe_api_method(self):
  import ast
  tree=ast.parse(pathlib.Path(bot.__file__).read_text());imports={alias.name for n in ast.walk(tree) if isinstance(n,ast.Import) for alias in n.names}
  self.assertFalse(imports & {'paramiko','subprocess','requests'})
  with self.assertRaises(ValueError):bot.Telegram('FAKE_SECRET').call('deleteWebhook',{})

class DecisionQueryTests(unittest.TestCase):
 def test_decision_query_returns_no_nonce_actor_or_chat_and_changes_nothing(self):
  with tempfile.TemporaryDirectory() as temp:
   base=pathlib.Path(temp)
   with approval_engine.connect(base) as db:
    db.execute('INSERT INTO approvals(nonce,candidate_id,manifest_sha256,report_sha256,expires,status,chat_id,updated) VALUES(?,?,?,?,?,?,?,?)',('a'*24,'decoder-fixture001','b'*64,'c'*64,time.time()+100,'PENDING',123,time.time()))
   with approval_engine.connect(base) as db:before=db.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
   result=approval_engine.latest_decisions(base);self.assertEqual(result['decisions'][0]['status'],'PENDING')
   self.assertFalse({'nonce','chat_id','actor'} & set(result['decisions'][0]))
   with approval_engine.connect(base) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM audit').fetchone()[0],before)
 def test_gateway_query_keeps_uid_check(self):
  class Connection:
   def settimeout(self,value):pass
   def recv(self,count):return b'{"query":"decisions"}\n'
  with patch.object(approval_engine,'latest_decisions',return_value={'status':'DECISIONS','decisions':[]}),patch.object(approval_gateway.production_workflow,'view',return_value={'requests':[]}):
   self.assertEqual(approval_gateway.handle(Connection(),42,{'bot_uid':42})['status'],'DECISIONS')
   with self.assertRaises(ValueError):approval_gateway.handle(None,999,{'bot_uid':42})

class OffsetWriterTests(unittest.TestCase):
 def test_slow_storage_does_not_block_input_and_pending_offsets_coalesce(self):
  entered=threading.Event();release=threading.Event();latest=threading.Event();saved=[]
  def slow(path,value):
   if not saved:entered.set();release.wait(2)
   saved.append(value)
   if value==99:latest.set()
  writer=bot.OffsetWriter(pathlib.Path('/fixture'),slow)
  try:
   writer.submit(1);self.assertTrue(entered.wait(1))
   for value in range(2,100):writer.submit(value)
   self.assertEqual(writer.pending,99);self.assertFalse(saved)
   release.set();self.assertTrue(latest.wait(1));self.assertEqual(saved,[1,99])
  finally:release.set();writer.close()
 def test_offset_file_remains_private_and_atomically_readable(self):
  with tempfile.TemporaryDirectory() as temp:
   path=pathlib.Path(temp)/'offset.json';bot.save_offset(path,42)
   self.assertEqual(json.loads(path.read_text()),{'offset':42});self.assertEqual(path.stat().st_mode&0o777,0o600)

if __name__=='__main__':unittest.main()
