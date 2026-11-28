import io,json,pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import finding_report
import operator_flow
import security_digest

class ChannelRolesTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name);(self.base/'reports').mkdir()
 def tearDown(self):self.temp.cleanup()
 def test_document_destination_depends_on_fixed_report_type(self):
  for name,expected in [('technical-latest.pdf','FAKE_TECH_TOKEN'),('vulnerability-latest.pdf','FAKE_ALERT_TOKEN'),('vulnerability-inventory-latest.json.gz','FAKE_ALERT_TOKEN')]:
   (self.base/'reports'/name).write_bytes(b'fixture')
   captured=[]
   class Opener:
    def open(self,request,timeout):
     captured.append(request.full_url)
     return io.BytesIO(json.dumps({'ok':True,'result':{'chat':{'id':123},'message_id':99}}).encode())
   with patch.object(finding_report,'read_json',return_value={'bot_token':'FAKE_TECH_TOKEN','chat_id':'123'}),patch('approval_engine.security_token',return_value='FAKE_ALERT_TOKEN'),patch('approval_engine.policy',return_value={'chat_id':123}),patch.object(finding_report.urllib.request,'build_opener',return_value=Opener()):
    result=finding_report.send_document(name,self.base)
   self.assertEqual(result['status'],'SENT');self.assertEqual(len(captured),1);self.assertIn('/bot'+expected+'/sendDocument',captured[0])
 def test_pdf_contents_do_not_cross_channel_roles(self):
  all_items=[('Sprawozdanie techniczne','fixture'),('Dekoder 1','operations-only'),('Podatności — co obejmuje raport','information-only'),('CVE-2026-12345 — High','vulnerability-detail')]
  captured=[]
  def render(path,items):captured.append(items);path.write_bytes(b'fixture-pdf')
  with patch.object(finding_report,'sections',return_value=all_items),patch.object(finding_report,'render',side_effect=render):
   technical=finding_report.build(self.base);vulnerabilities=finding_report.build(self.base,'vulnerabilities')
  self.assertEqual(technical['file'],'technical-latest.pdf');self.assertEqual(vulnerabilities['file'],'vulnerability-latest.pdf')
  self.assertNotIn('vulnerability-detail',str(captured[0]));self.assertNotIn('operations-only',str(captured[1]))
 def test_briefs_have_different_data_and_only_operations_has_action_navigation(self):
  common.atomic(self.base/'reports/decoder-intelligence-latest.json',{'duplicates':[{'sha256':'fixture'}]})
  common.atomic(self.base/'reports/vulnerabilities-latest.json',{'total_package_findings':50,'distinct_cves':4,'severity':{'High':40,'Critical':10}})
  ops='\n'.join(operator_flow.brief(self.base));info='\n'.join(security_digest.brief(self.base,query_alerts=False))
  self.assertIn('Powielone dekodery',ops);self.assertNotIn('Powielone dekodery',info)
  self.assertIn('PODATNOŚCI HOSTÓW',info);self.assertNotIn('PODATNOŚCI HOSTÓW',ops)
  self.assertIn('Zatwierdź i wykonaj',ops);self.assertNotIn('Zatwierdź i wykonaj',info)
if __name__=='__main__':unittest.main()
