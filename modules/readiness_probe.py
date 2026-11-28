"""Refresh auditor readiness from actual checks. No deployment and no service restart."""
import datetime as dt,json,time
from auditor_common import BASE,atomic,configuration_fingerprint,locked,now

def run(base=BASE,probes=None,fingerprint=configuration_fingerprint):
    if probes is None:
        import deployment_engine as engine
        import health_intelligence as health
        from effectiveness_monitor import resources
        probes={'services':engine.manager_health,'configuration':engine.validate_config,
                'detection':engine.production_health,'mitre_runtime':health.mitre,'resources':lambda:resources(delay=1)}
    if set(probes)!={'services','configuration','detection','mitre_runtime','resources'}:raise ValueError('PROBE_SET')
    with locked(base/'database/readiness-probe.lock'):
        before=fingerprint();checks={}
        for name,operation in probes.items():
            started=time.monotonic();value=None
            try:
                value=operation()
                if name=='mitre_runtime' and (value[0]!='OK' or value[1].get('warnings') or value[1].get('complete_tail') is not True):raise RuntimeError('MITRE_RUNTIME_UNCONFIRMED')
                if name=='resources' and (value['iowait_percent']>30 or value['memory_available_percent']<10):raise RuntimeError('RESOURCES_OUTSIDE_WINDOW_POLICY')
                if name=='detection':
                    d=value.get('detections',{})
                    if value.get('services')!='ACTIVE' or d.get('status')!='PASS' or d.get('total')!=7 or d.get('passed')!=7 or d.get('warnings')!=0:raise RuntimeError('DETECTION_CHECKS_INCOMPLETE')
                checks[name]={'status':'PASS','result':value,'seconds':round(time.monotonic()-started,3)}
            except Exception as error:
                code=str(error)
                checks[name]={'status':'FAIL','code':code if code.replace('_','').isalnum() and code.isupper() else type(error).__name__,'seconds':round(time.monotonic()-started,3)}
                if name=='configuration' and isinstance(getattr(error,'validation',None),dict):checks[name]['validation']=error.validation
                if name=='resources' and isinstance(value,dict):checks[name]['result']=value
        unchanged=fingerprint()==before
        passed=unchanged and all(row['status']=='PASS' for row in checks.values())
        report={'time':now(),'readiness':'READY' if passed else 'BLOCKED','mitre_blocker':checks['mitre_runtime']['status']!='PASS',
                'checks':checks,'configuration_unchanged':unchanged,'configuration_fingerprint':before,
                'scope':'Configuration validation and synthetic SSH/pfSense logtest only. No rule/decoder edit, deployment or restart.'}
        atomic(base/'reports/production-workflow-preflight-latest.json',report)
        return report

if __name__=='__main__':print(json.dumps(run()))
