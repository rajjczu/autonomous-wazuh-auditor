"""Bounded local operational metrics, no credentials or event data in the export."""
import argparse
import datetime as dt
import json
from pathlib import Path
import sqlite3
import time

from auditor_common import BASE,atomic,now,read_json

REPORTS=('orchestrator-latest.json','raw-evidence-latest.json','decoder-intelligence-latest.json','candidate-test-latest.json',
         'lab-controller-latest.json','lab-integrity-latest.json','lab-regression-latest.json','lab-sync-latest.json',
         'ai-latest.json','research-dispatcher-latest.json','pipeline-latest.json','effectiveness-latest.json')

def ro(path):
    return sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5)

def collect(base=BASE):
    result={'schema':1,'time':now(),'epoch':time.time(),'reports':{},'tasks':{'open':0,'P1':0,'P2':0,'P3':0},'module_errors':0,'rollback_errors':0,
            'sandbox_status':'UNKNOWN','regression_passed':0,'regression_total':0,'sync_status':'UNKNOWN','pending_proposals':0,'queues':{},'gemini':{'status':'UNKNOWN'}}
    reports={}
    for name in REPORTS:
        p=base/'reports'/name
        try:
            data=read_json(p,2*1024*1024);reports[name]=data
            stamp=data.get('finished') or data.get('time') or data.get('started')
            age=time.time()-dt.datetime.fromisoformat(stamp).timestamp() if stamp else time.time()-p.stat().st_mtime
            status=data.get('status','UNKNOWN')
            result['reports'][name]={'age_seconds':round(age),'status':status}
            if age< -60 or status in ('ERROR','FAIL','ROLLBACK_UNCONFIRMED'):result['module_errors']+=1
        except (OSError,ValueError,TypeError):result['reports'][name]={'age_seconds':-1,'status':'UNAVAILABLE'}
    result['orchestrator_status']=reports.get('orchestrator-latest.json',{}).get('status','UNKNOWN')
    result['orchestrator_state']={'OK':0,'REVIEW':1,'ERROR':2}.get(result['orchestrator_status'],3)
    result['last_successful_cycle']=reports.get('pipeline-latest.json',{}).get('last_successful_cycle')
    try:result['last_successful_cycle_epoch']=dt.datetime.fromisoformat(result['last_successful_cycle']).timestamp()
    except (ValueError,TypeError):result['last_successful_cycle_epoch']=0
    result['sandbox_status']=reports.get('lab-controller-latest.json',{}).get('status','UNKNOWN')
    result['sandbox_state']={'PASS':0,'FAIL':1,'HOLD':2}.get(result['sandbox_status'],3)
    regression=reports.get('lab-regression-latest.json',{}).get('summary',{})
    result['regression_passed']=regression.get('passed',0);result['regression_total']=regression.get('total',0)
    result['sync_status']=reports.get('lab-sync-latest.json',{}).get('status','UNKNOWN')
    result['sync_state']=0 if result['sync_status'] in ('UP_TO_DATE','SYNCED') else 1 if result['sync_status']=='SYNC_REQUIRED' else 2
    candidate=reports.get('candidate-test-latest.json',{})
    if candidate.get('rollback_error'):result['rollback_errors']+=1
    try:
        with ro(base/'database/tasks.db') as db:
            for priority,count in db.execute("SELECT priority,COUNT(*) FROM tasks WHERE status='OPEN' GROUP BY priority"):
                result['tasks'][priority]=count;result['tasks']['open']+=count
    except sqlite3.Error:result['module_errors']+=1
    try:
        with ro(base/'database/approvals.db') as db:
            result['pending_proposals']=db.execute("SELECT COUNT(*) FROM approvals WHERE status='PENDING' AND expires>?",(time.time(),)).fetchone()[0]
    except sqlite3.Error:pass
    try:
        with ro(base/'database/approvals.db') as db:
            result['production_states']={state:count for state,count in db.execute('SELECT status,COUNT(*) FROM production_requests GROUP BY status')}
    except sqlite3.Error:result['production_states']={}
    ai=reports.get('ai-latest.json',{})
    models=ai.get('models',[])
    result['gemini']={'status':'OK' if any(m.get('last_status')=='OK' for m in models) else 'UNKNOWN',
                      'models_ok':sum(m.get('last_status')=='OK' for m in models),'models_blocked':sum(m.get('blocked_until',0)>time.time() for m in models),
                      'rpm_remaining':sum(m.get('rpm_left',0) for m in models),'rpd_remaining':sum(m.get('rpd_left',0) for m in models),
                      'tpm_remaining':sum(m.get('tpm_left',0) for m in models),'limits_source':'existing shared ai.db accounting and local model configuration'}
    result['queues']['ai']=sum(v for k,v in ai.get('active_tasks',{}).items() if k in ('pending','needs_review'))
    result['queues']['research']=sum(not r.get('reviewer_json') for r in reports.get('research-dispatcher-latest.json',{}).get('tasks',[]))
    result['queues']['candidate']=0
    for p in list((base/'proposals/candidates').glob('*/state.json'))[:100]:
        try:
            state=read_json(p,16384)
            if state['status'] in ('CANDIDATE_NOT_TESTED','HOLD'):result['queues']['candidate']+=1
        except (OSError,ValueError,KeyError):result['module_errors']+=1
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);a=p.parse_args()
    result=collect(a.base);atomic(a.base/'reports/zabbix-metrics.json',result)
    print(json.dumps(result))

if __name__=='__main__':main()
