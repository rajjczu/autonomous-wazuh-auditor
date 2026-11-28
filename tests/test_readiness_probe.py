import pathlib,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'modules'))
import readiness_probe as probe
class ReadinessProbeTests(unittest.TestCase):
 def setUp(self):self.temp=tempfile.TemporaryDirectory();self.base=pathlib.Path(self.temp.name)
 def tearDown(self):self.temp.cleanup()
 def probes(self):return {'services':lambda:None,'configuration':lambda:None,'detection':lambda:{'services':'ACTIVE','detections':{'status':'PASS','total':7,'passed':7,'warnings':0}},'mitre_runtime':lambda:('OK',{'warnings':0,'complete_tail':True}),'resources':lambda:{'iowait_percent':5,'memory_available_percent':50}}
 def test_full_check_replaces_old_stale_blocker_with_actual_ready(self):
  from auditor_common import atomic,read_json
  atomic(self.base/'reports/production-workflow-preflight-latest.json',{'readiness':'BLOCKED','mitre_blocker':True})
  result=probe.run(self.base,self.probes(),lambda:{'fixture':'same'})
  self.assertEqual(result['readiness'],'READY');self.assertFalse(result['mitre_blocker']);self.assertTrue(result['configuration_unchanged'])
 def test_partial_detection_never_marks_ready(self):
  checks=self.probes();checks['detection']=lambda:{'services':'ACTIVE','detections':{'status':'PASS','total':6,'passed':6,'warnings':0}}
  self.assertEqual(probe.run(self.base,checks,lambda:{})['readiness'],'BLOCKED')
 def test_unknown_mitre_window_never_marks_ready(self):
  checks=self.probes();checks['mitre_runtime']=lambda:('UNKNOWN',{'warnings':0,'complete_tail':False})
  result=probe.run(self.base,checks,lambda:{});self.assertEqual(result['readiness'],'BLOCKED');self.assertTrue(result['mitre_blocker'])
 def test_resource_policy_kept_distinct_from_high_alarm_threshold(self):
  checks=self.probes();checks['resources']=lambda:{'iowait_percent':40,'memory_available_percent':50}
  result=probe.run(self.base,checks,lambda:{});self.assertEqual(result['readiness'],'BLOCKED');self.assertEqual(result['checks']['resources']['code'],'RESOURCES_OUTSIDE_WINDOW_POLICY');self.assertEqual(result['checks']['resources']['result']['iowait_percent'],40)
 def test_configuration_drift_blocks(self):
  with patch.object(probe,'atomic'):
   self.assertEqual(probe.run(self.base,self.probes(),iter([{'a':1},{'a':2}]).__next__)['readiness'],'BLOCKED')
 def test_failed_check_does_not_echo_private_exception(self):
  checks=self.probes()
  def fail():raise RuntimeError('FAKE SECRET VALUE')
  checks['configuration']=fail
  result=probe.run(self.base,checks,lambda:{})
  self.assertEqual(result['readiness'],'BLOCKED');self.assertNotIn('FAKE SECRET VALUE',str(result))
 def test_configuration_validation_distinguishes_info_from_real_failure(self):
  import deployment_engine as engine
  from types import SimpleNamespace
  cases=[(0,"INFO: rule_tree_memory_warning set",False),(0,"WARNING: fixture detail",True),(0,"ERROR (1234): fixture detail",True),(2,"",True)]
  for code,text,failed in cases:
   with self.subTest(code=code,text=text),patch.object(engine.subprocess,'run',return_value=SimpleNamespace(returncode=code,stdout=text,stderr='')):
    if failed:
     with self.assertRaises(RuntimeError) as result:engine.validate_config()
     self.assertEqual(result.exception.validation['returncode'],code)
     self.assertNotIn('fixture detail',str(result.exception.validation))
    else:engine.validate_config()
if __name__=='__main__':unittest.main()
