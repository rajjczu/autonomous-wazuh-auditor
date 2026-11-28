"""Release privacy and offline configuration boundaries; synthetic values only."""
import json,pathlib,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
import scan_publication as guard
import configure_site as site

class PublicationTests(unittest.TestCase):
 def test_findings_never_include_matched_secret_values(self):
  secret='AIza'+('X'*35);private='.'.join(('192','168','77','9'))
  result=guard.scan_text('credential='+secret+' host='+private,'fixture.txt')
  self.assertEqual({x['rule'] for x in result},{'google-api-key','private-network-address'})
  self.assertNotIn(secret,json.dumps(result));self.assertNotIn(private,json.dumps(result))
 def test_public_examples_hashes_and_variable_credentials_are_accepted(self):
  text='host="192.0.2.15"\nhash_value="'+'a'*64+'"\npassword = read_private_file()\n'
  self.assertEqual(guard.scan_text(text,'example.py'),[])
 def test_runtime_databases_are_rejected_even_without_secret_patterns(self):
  with tempfile.TemporaryDirectory() as temp:
   root=pathlib.Path(temp);(root/'database').mkdir();(root/'database/state.db').write_bytes(b'fixture')
   self.assertEqual(guard.scan(root)['findings'][0]['rule'],'forbidden-private-or-runtime-file')
 def test_nonempty_json_credentials_are_rejected_without_disclosing_them(self):
  value='fixture'+'-credential'
  result=guard.scan_text(json.dumps({'password':value}),'examples/indexer.json.example')
  self.assertEqual(result[0]['rule'],'nonempty-credential-config');self.assertNotIn(value,json.dumps(result))
 def test_configurator_refuses_repository_output_and_existing_directories(self):
  with tempfile.TemporaryDirectory() as temp:
   root=pathlib.Path(temp)/'source';root.mkdir()
   for target in (root,root/'nested',root.parent):
    with self.assertRaises(ValueError):site.build(target,'192.0.2.15','192.0.2.44','192.0.2.0/24',source=root)
 def test_configurator_creates_bound_host_copy_without_mutating_source(self):
  with tempfile.TemporaryDirectory() as temp:
   root=pathlib.Path(temp)/'source';(root/'modules').mkdir(parents=True)
   original="socket.gethostname()!='wazuh'\nhost='192.0.2.15'\nlab='192.0.2.44'\nnetwork='192.0.2.0/24'\n"
   path=root/'modules/fixture.py';path.write_text(original)
   (root/'deployment').mkdir();(root/'deployment/wazuh-auditor-bot.service').write_text('User=auditor-bot\nAfter=wazuh-auditor-bot.service\n')
   output=pathlib.Path(temp)/'deployment'
   site.build(output,'198.51.100.15','198.51.100.44','198.51.100.0/24',production_host='manager-example',operator_user='soc-bot',source=root)
   text=(output/'modules/fixture.py').read_text();self.assertIn('198.51.100.15',text);self.assertIn("!='manager-example'",text)
   self.assertEqual(path.read_text(),original);self.assertFalse((output/'.git').exists())
   service=(output/'deployment/wazuh-auditor-bot.service').read_text();self.assertIn('User=soc-bot',service);self.assertIn('After=wazuh-auditor-bot.service',service)

if __name__=='__main__':unittest.main()
