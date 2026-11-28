import copy,http.client,json,pathlib,sqlite3,sys,tempfile,threading,time,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import auditor_status as status
import operator_explanations as explanations
import operator_web as web
import telegram_reports as reports

class StatusTests(unittest.TestCase):
 def setUp(self):self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name)
 def tearDown(self):self.temp.cleanup()
 def test_missing_sources_are_visible_instead_of_claiming_healthy(self):
  view=status.build_status(self.base)
  self.assertEqual(view['cycle']['status'],'UNKNOWN');self.assertTrue(view['warnings']);self.assertEqual(view['checks']['unit_tests']['report']['available'],False)
 def test_private_manifest_and_event_payload_are_never_in_view(self):
  folder=self.base/'proposals/candidates/decoder-fixture000'
  common.atomic(folder/'state.json',{'id':'decoder-fixture000','status':'TESTED_PENDING_HUMAN_REVIEW','manifest_sha256':'a'*64})
  common.atomic(folder/'manifest.json',{'template':'remove-identical-sysmon-v1','reason':'PRIVATE_SENTINEL','payload':'<secret>PRIVATE_SENTINEL</secret>'})
  common.atomic(folder/'test-report.json',{'status':'TESTED_PENDING_HUMAN_REVIEW','rollback_verified':True,'full_log':'PRIVATE_SENTINEL','steps':{}})
  common.atomic(self.base/'reports/pipeline-latest.json',{'results':[{'module':'raw_evidence','status':'OK','detail':{'status':'READY','full_log':'PRIVATE_SENTINEL'}}]})
  view=status.build_status(self.base);self.assertEqual(len(view['candidates']),1);self.assertNotIn('PRIVATE_SENTINEL',json.dumps(view))
 def test_only_present_tasks_are_counted_as_current(self):
  (self.base/'database').mkdir()
  with sqlite3.connect(self.base/'database/tasks.db') as db:
   db.execute('CREATE TABLE tasks(id,priority,status,present,last_seen)');db.execute('CREATE TABLE history(seq,time,task_id,action)')
   db.executemany('INSERT INTO tasks VALUES(?,?,?,?,?)',[('health:iowait','P2','OPEN',1,common.now()),('report:old','P2','OPEN',0,common.now())])
  view=status.build_status(self.base);self.assertEqual(view['open_present'],1);self.assertEqual(view['open_historical'],1);self.assertEqual(view['task_counts']['P2'],1)
 def test_public_prompt_has_only_fixed_generic_topics(self):
  self.assertNotIn('192.168.',explanations.public_prompt());self.assertNotIn('200153',explanations.public_prompt());self.assertNotIn('/opt/',explanations.public_prompt())
  parsed=explanations.validate(json.dumps({'topics':status.GLOSSARY}));self.assertEqual(set(parsed),set(status.GLOSSARY))
 def test_model_cannot_return_links_commands_or_unexpected_fields(self):
  for value in ('Użyj sudo systemctl restart wazuh-manager, aby poprawić konfigurację.','Odwiedź https://example.com, aby uzyskać dodatkowe informacje.','Tu odczytano ponad 300 zdarzeń w tym środowisku produkcyjnym.'):
   data=dict(status.GLOSSARY);data['io']=value
   with self.assertRaises(ValueError):explanations.validate(json.dumps({'topics':data}))
  with self.assertRaises(ValueError):explanations.validate('{"topics":{},"action":"deploy"}')
 def test_report_chunks_preserve_every_line_within_telegram_limit(self):
  parts=['Rozdział '+str(i)+'\n'+'\n'.join('Wiersz '+str(i)+'-'+str(j)+' '+('x'*90) for j in range(12)) for i in range(10)]
  output=reports.chunks(parts);self.assertTrue(all(len(x)<4096 for x in output))
  for i in range(10):
   for j in range(12):self.assertIn('Wiersz '+str(i)+'-'+str(j)+' ', '\n'.join(output))
 def test_event_failure_is_reserved_and_not_sent_repeatedly(self):
  view=status.build_status(self.base);view['cycle']['status']='ERROR';calls=[]
  def broken(text):calls.append(text);raise OSError('FAKE_SECRET')
  with patch.object(reports,'build_status',return_value=view):
   first=reports.run('check',self.base,broken);second=reports.run('check',self.base,broken)
  self.assertEqual(first['status'],'SEND_UNCERTAIN');self.assertEqual(second['status'],'NO_NEW_EVENTS');self.assertEqual(len(calls),1);self.assertNotIn('FAKE_SECRET',json.dumps(first))
 def test_resolved_event_can_be_reported_if_it_happens_again(self):
  view=status.build_status(self.base);view['cycle']['status']='ERROR';calls=[]
  with patch.object(reports,'build_status',side_effect=lambda base:view):
   reports.run('check',self.base,lambda text:calls.append(text) or len(calls))
   view['cycle']['status']='OK';reports.run('check',self.base,lambda text:calls.append(text) or len(calls))
   view['cycle']['status']='ERROR';reports.run('check',self.base,lambda text:calls.append(text) or len(calls))
  self.assertEqual(len(calls),2)
 def test_old_approval_for_changed_test_report_is_not_notified_as_valid(self):
  view=status.build_status(self.base);view['candidates']=[{'id':'decoder-fixture000','approval':{'status':'PENDING','expired':False,'version_current':False}}]
  self.assertFalse(reports.events(view))

class WebTests(unittest.TestCase):
 def setUp(self):
  self.server=web.Server(('127.0.0.1',0),web.Handler);self.server.page=b'<html lang="pl">fixture</html>'
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
 def tearDown(self):self.server.shutdown();self.server.server_close();self.thread.join(2)
 def request(self,method,path,host='192.0.2.15:8788'):
  connection=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
  connection.request(method,path,headers={'Host':host});reply=connection.getresponse();result=(reply.status,dict(reply.getheaders()),reply.read());connection.close();return result
 def test_page_has_security_headers_and_no_write_endpoint(self):
  code,headers,body=self.request('GET','/');self.assertEqual(code,200);self.assertIn('Content-Security-Policy',headers);self.assertEqual(headers['Cache-Control'],'no-store')
  self.assertEqual(self.request('POST','/api/deploy')[0],405);self.assertEqual(self.request('GET','/etc/shadow')[0],404)
 def test_status_is_json_and_untrusted_host_is_rejected(self):
  with patch.object(web.SNAPSHOT,'get',return_value=b'{"schema":1}'):
   self.assertEqual(json.loads(self.request('GET','/api/status')[2]),{'schema':1})
  self.assertEqual(self.request('GET','/','untrusted.example')[0],403)
 def test_public_addresses_are_blocked(self):
  self.assertTrue(web.permitted('192.0.2.20'));self.assertTrue(web.permitted('127.0.0.1'));self.assertFalse(web.permitted('8.8.8.8'));self.assertFalse(web.permitted('198.51.100.15'))

if __name__=='__main__':unittest.main()
