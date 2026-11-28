import copy,json,pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import auditor_common as common
import adaptive_xml as x
import adaptive_agent as agent
import adaptive_research as research
import vulnerability_explanations as guidance

SOURCE={'id':'wazuh_decoders','url':research.DOCS['wazuh_decoders'],'sha256':'a'*64,'text':'Public decoder documentation.'}
REVIEW={'model':'fixture-model-b','verdict':'AGREE','citations':['wazuh_decoders']}
class XMLCompilerTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name);self.root=self.base/'wazuh'
  (self.root/'etc/decoders').mkdir(parents=True);(self.root/'etc/rules').mkdir()
  (self.root/'etc/ossec.conf').write_text('<ossec_config><ruleset><decoder_dir>etc/decoders</decoder_dir><rule_dir>etc/rules</rule_dir></ruleset></ossec_config>')
  self.common='<decoder name="ordinary-app"><prematch>^app:</prematch></decoder>'
  (self.root/'etc/decoders/app.xml').write_text(self.common)
  (self.root/'etc/decoders/local_decoder.xml').write_text(self.common+'\n<decoder name="other"><prematch>^other:</prematch></decoder>')
  (self.root/'etc/rules/local_rules.xml').write_text('<group name="fixture,"><rule id="100100" level="3"><description>Fixture</description></rule></group>')
  common.atomic(self.base/'reports/raw-evidence-latest.json',{'sample_id':'sample-fixture001'})
  self.cases=[{'event_id':str(n),'metadata':{'eventdata':{'DestinationIp':'203.0.113.8'}}} for n in (1,3,5)]
  self.production={'errors':[],'files':{'fixture':'hash'}};self.refs=x.file_references(self.root)
 def tearDown(self):self.temp.cleanup()
 def action(self,operation='deduplicate_decoders'):
  source=next(k for k,v in self.refs.items() if v['path'].endswith('local_decoder.xml'));reference=next(k for k,v in self.refs.items() if v['path'].endswith('/app.xml'))
  return {'tool':'prepare_xml','args':{'operation':operation,'source_ref':source,'reference_ref':reference},'model':'fixture-model-a','citations':['wazuh_decoders']}
 def compile(self,a=None,review=None,production=None):return x.compile_candidate(a or self.action(),self.refs,[SOURCE],review or REVIEW,'novel-task-id',self.base,self.root,production or self.production,cases_loader=lambda b,s:(self.cases,'e'*64))
 def test_general_deduplication_does_not_require_sysmon_or_58_definitions(self):
  before=(self.root/'etc/decoders/local_decoder.xml').read_text();result=self.compile();folder=self.base/'proposals/candidates'/result['id'];manifest=common.read_json(folder/'manifest.json')
  payload=(folder/'payload.xml').read_text();self.assertNotIn('ordinary-app',payload);self.assertIn('other',payload)
  self.assertEqual(manifest['dependency_analysis']['definitions_removed'],1);self.assertEqual(manifest['expected_results']['comparison'],'EXACT_EQUIVALENCE');self.assertEqual((self.root/'etc/decoders/local_decoder.xml').read_text(),before)
 def test_inspection_prefers_removing_copies_from_mixed_local_file(self):
  result=x.inspect_decoders(self.refs,self.root,self.base);choice=result['operations'][0]
  self.assertTrue(self.refs[choice['source_ref']]['path'].endswith('local_decoder.xml'))
 def test_candidate_changes_when_the_production_baseline_changes(self):
  a=self.compile();b=self.compile(production={'errors':[],'files':{'fixture':'changed'}});self.assertNotEqual(a['id'],b['id'])
 def test_existing_candidate_is_immutable_across_repeated_analysis(self):
  a=self.compile();b=self.compile(review={**REVIEW,'reason':'Another valid public explanation.'});self.assertEqual(a['manifest_sha256'],b['manifest_sha256'])
 def test_same_model_cannot_review_its_own_strategy(self):
  with self.assertRaises(ValueError):self.compile(review={**REVIEW,'model':'fixture-model-a'})
 def test_missing_or_fabricated_citation_blocks_compilation(self):
  a=self.action();a['citations']=['unprovided']
  with self.assertRaises(ValueError):self.compile(a)
 def test_changed_source_hash_blocks_compilation(self):
  (self.root/'etc/decoders/local_decoder.xml').write_text(self.common+'<!-- changed -->')
  with self.assertRaises(ValueError):self.compile()
 def test_no_identical_nodes_produces_no_candidate(self):
  with self.assertRaises(ValueError):x.deduplicate('<decoder name="a"/>','<decoder name="b"/>')
 def test_field_normalization_requires_case_equivalence_and_real_source_field(self):
  text='<decoder name="fixture"><regex>(.*)</regex><order>destinationip</order></decoder>'
  result,details=x.normalize_order(text,'destinationip','DestinationIp',self.cases);self.assertIn('DestinationIp',result);self.assertEqual(details['fields_changed'],1)
  with self.assertRaises(ValueError):x.normalize_order(text,'destinationip','SourceIp',self.cases)
  with self.assertRaises(ValueError):x.normalize_order(text,'destinationip','DESTINATIONIP',self.cases)
 def test_field_oracle_preserves_rule_and_every_other_decoded_value(self):
  before=[{'predecoder':{},'decoder':{'name':'fixture','eventdata.destinationip':'203.0.113.8','user':'fixture'},'rule':{'id':'1','level':'3'}}]
  contract={'comparison':'DECODER_FIELD_RENAME','renames':[{'from':'destinationip','to':'DestinationIp'}]};expected,_=x.expected_after(before,contract)
  x.compare(before,expected,contract);bad=copy.deepcopy(expected);bad[0]['rule']['level']='0'
  with self.assertRaises(RuntimeError):x.compare(before,bad,contract)
 def test_source_field_value_mismatch_blocks_false_repair(self):
  before=[{'decoder':{'eventdata.destinationip':'wrong-source-value'},'rule':{}}];contract={'comparison':'DECODER_FIELD_RENAME','renames':[{'from':'destinationip','to':'DestinationIp'}]}
  with self.assertRaises(ValueError):x.verify_source_fields(before,self.cases,contract)
 def test_no_relevant_case_is_not_counted_as_coverage(self):
  with self.assertRaises(ValueError):x.expected_after([{'decoder':{'name':'unrelated'},'rule':{}}],{'comparison':'DECODER_FIELD_RENAME','renames':[{'from':'destinationip','to':'DestinationIp'}]})
 def test_mitre_successor_must_come_from_public_revoked_by_relationship(self):
  old={'id':'attack-pattern--old','type':'attack-pattern','revoked':True,'external_references':[{'source_name':'mitre-attack','external_id':'T1000'}]};new={'id':'attack-pattern--new','type':'attack-pattern','external_references':[{'source_name':'mitre-attack','external_id':'T1001'}]}
  relation={'id':'relationship--fixture','type':'relationship','relationship_type':'revoked-by','source_ref':old['id'],'target_ref':new['id']}
  common.atomic(self.base/'data/references/enterprise-attack.json',{'objects':[old,new,relation]})
  mapping,digest=x.revoked_mapping(self.base);self.assertEqual(mapping,{'T1000':'T1001'});self.assertEqual(len(digest),64)
  result,details=x.replace_mitre('<group><rule><mitre><id>T1000</id></mitre><description>T1000 stays in description</description></rule></group>',mapping)
  self.assertIn('<id>T1001</id>',result);self.assertIn('T1000 stays in description',result)
 def test_mitre_oracle_rejects_severity_or_decoder_changes(self):
  before=[{'predecoder':{},'decoder':{'name':'fixture'},'rule':{'id':'1','level':'5','mitre.id':"['T1000']"}}];contract={'comparison':'MITRE_REPLACEMENT','mitre_replacements':{'T1000':'T1001'}}
  after,_=x.expected_after(before,contract);x.compare(before,after,contract);after[0]['decoder']['name']='changed'
  with self.assertRaises(RuntimeError):x.compare(before,after,contract)

class GuidanceCacheTests(unittest.TestCase):
 def setUp(self):self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name)
 def tearDown(self):self.temp.cleanup()
 def note(self,**kwargs):
  note={'cve':'CVE-2026-99999','time':common.now(),'meaning':'Publiczny opis znaczenia luki.','exposure_check':'Sprawdź rzeczywiste użycie komponentu.','remediation':'Zaplanuj poprawkę producenta.','primary_model':'fixture-a','review':{'model':'fixture-b','verdict':'AGREE','citations':['cve_source']},'sources':[{'id':'cve_source','url':'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/99xxx/CVE-2026-99999.json','sha256':'a'*64}]}
  note.update(kwargs);common.atomic(self.base/'data/public-cve-notes/CVE-2026-99999.json',note);return note
 def test_independent_public_note_is_used_without_host_data_export(self):
  n=self.note();result=guidance.explanation({'cve':n['cve'],'agent':'PRIVATE_SENTINEL'},self.base);self.assertEqual(result[0],n['meaning']);self.assertNotIn('PRIVATE_SENTINEL',str(result))
 def test_curated_explanation_has_precedence_over_generated_advice(self):
  cve='CVE-2026-24061';n=self.note(cve=cve,meaning='Generated advice lacks package distinction.')
  common.atomic(self.base/('data/public-cve-notes/'+cve+'.json'),n)
  self.assertEqual(guidance.explanation({'cve':cve},self.base),guidance.NOTES[cve])
 def test_unreviewed_or_same_model_note_is_not_used(self):
  self.note(review={'model':'fixture-a','verdict':'AGREE','citations':['cve_source']});self.assertIsNone(guidance.cached_note({'cve':'CVE-2026-99999'},self.base))
 def test_stale_note_requires_new_research(self):
  self.note(time='2020-01-01T00:00:00+00:00');self.assertIsNone(guidance.cached_note({'cve':'CVE-2026-99999'},self.base))
 def test_overlong_cached_guidance_is_not_used(self):
  self.note(meaning='m'*351);self.assertIsNone(guidance.cached_note({'cve':'CVE-2026-99999'},self.base))
 def test_scope_mismatch_prevents_publishing_note(self):
  a={'tool':'publish_vulnerability_guidance','args':{'cve':'CVE-2026-99999','meaning':'Meaning','exposure_check':'Check','remediation':'Fix'},'citations':['cve_source'],'model':'fixture-a'}
  with self.assertRaises(ValueError):agent.Tools(self.base).execute(a,{'problem':{'cve':'CVE-2026-12345'},'sources':[]})

if __name__=='__main__':unittest.main()
