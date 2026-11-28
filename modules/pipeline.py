"""Bounded local integration. Production deployment is never an automatic step."""
import argparse
import datetime as dt
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

from auditor_common import BASE,atomic,locked,now,read_json

def fresh(path,seconds):
    return path.is_file() and not path.is_symlink() and 0<=time.time()-path.stat().st_mtime<seconds

def stage(report,name,call):
    try:
        result=call()
        if isinstance(result,dict) and result.get('status') in ('HOLD','FAIL','ERROR','ROLLBACK_UNCONFIRMED'):
            report['status']='REVIEW'
        report['results'].append({'module':name,'status':'OK','detail':result})
        return result
    except Exception as e:
        report['results'].append({'module':name,'status':'HOLD' if isinstance(e,(ValueError,BlockingIOError)) else 'ERROR','error_type':type(e).__name__})
        report['status']='REVIEW'
        return None

def advisory_cli(base,name,args=(),timeout=120):
    allowed={'solution_engine.py','candidate_preflight.py','evidence_collector.py','candidate_generator.py','proposal_engine.py','knowledge_base.py','ai_worker.py','lab_sync.py'}
    if name not in allowed:raise ValueError('UNSUPPORTED_ADVISORY_MODULE')
    script=base/name if name=='ai_worker.py' else base/'modules'/name
    p=subprocess.run([sys.executable,str(script),*args],cwd=base,text=True,capture_output=True,timeout=timeout)
    if p.returncode:raise ValueError('ADVISORY_MODULE_HOLD')
    return {'status':'OK','returncode':0}

def recover(base):
    from candidate_test_engine import rpc
    import lab_regression
    with locked(base/'database/lab-controller.lock'):
        result=rpc({'op':'recover','force':True},timeout=600)
        if result['pending']:raise RuntimeError('RECOVERY_REQUIRED')
        pending=[p for p in (base/'database/candidate-transactions').glob('txn-*.json') if read_json(p).get('phase')=='RECOVERY_REQUIRED']
        if pending:
            if lab_regression.verify_integrity()[0]['status']!='PASS':raise RuntimeError('RECOVERY_INTEGRITY')
            for p in pending:
                data=read_json(p);data.update(phase='COMPLETE',recovered_at=now(),status='HOLD_RETEST_REQUIRED')
                atomic(p,data)
        return {'recovered':len(result['recovered']),'pending':result['pending']}

def latest_candidate(base):
    rows=[]
    for p in list((base/'proposals/candidates').glob('*/state.json'))[:100]:
        data=read_json(p,16384)
        rows.append((p.stat().st_mtime,data))
    current=[row for row in rows if row[1].get('status')!='SUPERSEDED']
    return max(current or rows,key=lambda row:row[0])[1] if rows else None

def monitor_cycle(base):
    from effectiveness_monitor import capture
    path=base/'reports/deployment-latest.json'
    deployed=path.exists() and read_json(path).get('phase')=='DEPLOYED'
    return capture(base,live=deployed)

def history(base,cid,status):
    import task_manager
    db=task_manager.connect(base)
    try:
        with db:
            task_manager.event(db,'decoder:redundant-sysmon','CANDIDATE_'+status,cid,now())
    finally:db.close()

def approval_history(base):
    import task_manager
    path=base/'database/approvals.db'
    if not path.exists():return {'status':'NO_APPROVAL_EVENTS','imported':0}
    target=task_manager.connect(base)
    try:
        target.execute('CREATE TABLE IF NOT EXISTS workflow_cursor (name TEXT PRIMARY KEY,value INTEGER NOT NULL)')
        saved=target.execute("SELECT value FROM workflow_cursor WHERE name='approval_audit'").fetchone()
        cursor=saved[0] if saved else 0
        with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5) as source:
            rows=source.execute('SELECT seq,time,candidate_id,action,detail FROM audit WHERE seq>? ORDER BY seq LIMIT 100',(cursor,)).fetchall()
        imported=0
        with target:
            for seq,stamp,cid,action,detail in rows:
                from auditor_common import ident
                ident(cid)
                manifest=read_json(base/'proposals/candidates'/cid/'manifest.json')
                task=manifest['task_id']
                if not target.execute('SELECT 1 FROM tasks WHERE id=?',(task,)).fetchone():break
                task_manager.event(target,task,'APPROVAL_'+action,cid+':'+detail,dt.datetime.fromtimestamp(stamp,dt.timezone.utc).isoformat())
                cursor=seq;imported+=1
            if imported:target.execute("INSERT INTO workflow_cursor VALUES('approval_audit',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",(cursor,))
        return {'status':'IMPORTED','imported':imported,'cursor':cursor}
    finally:target.close()

def cycle(base=BASE,test_candidates=True):
    if base==BASE:
        config=Path('/etc/wazuh-auditor/pipeline.json')
        if not config.exists() or read_json(config).get('enabled') is not True:
            return {'status':'STAGED_NOT_ENABLED','results':[],'production_deployment':'DISABLED_IN_AUTOMATION'}
    with locked(base/'database/pipeline.lock'):
        report={'version':'2.5.0','time':now(),'status':'OK','results':[],'production_deployment':'DISABLED_IN_AUTOMATION'}
        previous=base/'reports/pipeline-latest.json'
        if previous.exists():report['last_successful_cycle']=read_json(previous).get('last_successful_cycle')
        stage(report,'recovery',lambda:recover(base))
        def private_retention():
            from raw_evidence_collector import prune
            from auditor_common import safe_dir
            with locked(base/'database/lab-controller.lock'):
                prune(safe_dir(base/'data/private/test-results'),0,time.time(),maximum=64*1024*1024,prefixes=('txn-','parser-probe-'))
            return {'status':'BOUNDED','retention_days':7,'test_results_max_bytes':64*1024*1024}
        stage(report,'private_test_retention',private_retention)
        def evidence():
            from raw_evidence_collector import collect
            result=read_json(base/'reports/raw-evidence-latest.json') if fresh(base/'reports/raw-evidence-latest.json',86400) else collect(base)
            return {k:result[k] for k in ('sample_id','status','case_count','malformed_records')}
        sample=stage(report,'raw_evidence',evidence)
        def decoder():
            from decoder_intelligence import inventory
            from auditor_common import sha
            path=base/'reports/decoder-intelligence-latest.json'
            result=read_json(path) if fresh(path,86400) else None
            if result:
                for rel in ('etc/decoders/local_decoder.xml','etc/decoders/decoder-linux-sysmon.xml'):
                    source=Path('/var/ossec')/rel
                    if not source.is_file() or source.is_symlink() or sha(source.read_bytes())!=result['file_sha256'].get(rel):result=None;break
            if result is None:result=inventory();atomic(path,result)
            return {'status':result['status'],'duplicates':len(result['duplicates']),'parse_errors':len(result['parse_errors'])}
        decoders=stage(report,'decoder_intelligence',decoder)
        def suppression():
            from suppression_review import review
            result=review(base)
            return {'status':'HOLD_MANUAL_REVIEW','findings':len(result['findings']),'production_changed':False}
        stage(report,'suppression_review',suppression)
        # Inherited advisory modules are local. None of these commands requests AI generation.
        stage(report,'ai_public_report',lambda:advisory_cli(base,'ai_worker.py',['--report']))
        stage(report,'mitre_validation',lambda:advisory_cli(base,'knowledge_base.py',['validate']))
        stage(report,'public_mitre_proposals',lambda:advisory_cli(base,'proposal_engine.py'))
        stage(report,'solution_engine',lambda:advisory_cli(base,'solution_engine.py',['--base',str(base)]))
        stage(report,'candidate_preflight',lambda:advisory_cli(base,'candidate_preflight.py',['--base',str(base)]))
        if sample:
            from candidate_generator import analyze_raw
            from raw_evidence_collector import load_cases
            def classify():
                cases,_=load_cases(base,sample['sample_id']);result=analyze_raw(cases)
                atomic(base/'proposals/raw-classification-latest.json',result)
                return {'status':'CLASSIFIED_HOLD','sample_count':result['sample_count'],'suppression_generated':False}
            stage(report,'raw_classification',classify)
        def live_evidence():
            from effectiveness_monitor import resources
            path=base/'proposals/evidence-200153-latest.json'
            if fresh(path,6*3600):return {'status':'CURRENT_BOUNDED_SAMPLE'}
            if resources()['iowait_percent']>60:return {'status':'DEFERRED_IO_PRESSURE'}
            return advisory_cli(base,'evidence_collector.py',['--rule','200153','--minutes','15','--size','20'],timeout=210)
        stage(report,'live_evidence',live_evidence)
        if (base/'proposals/evidence-200153-latest.json').exists():
            stage(report,'legacy_evidence_classification',lambda:advisory_cli(base,'candidate_generator.py'))
        from adaptive_agent import enabled as adaptive_enabled
        if adaptive_enabled(base):
            def adaptive_status():
                path=base/'reports/adaptive-agent-latest.json'
                current=read_json(path) if path.exists() else {}
                return {'status':'ADAPTIVE_AGENT_OWNS_GENERATION','time':current.get('time'),'counts':current.get('counts',{})}
            stage(report,'adaptive_investigation',adaptive_status)
        else:
            state=latest_candidate(base)
            if state and state['status']=='TESTED_PENDING_HUMAN_REVIEW':
                test=base/'proposals/candidates'/state['id']/'test-report.json'
                if not fresh(test,86400):
                    atomic(base/'proposals/candidates'/state['id']/'state.json',{**state,'status':'SUPERSEDED','time':now(),'reason':'TEST_WINDOW_EXPIRED'})
                    state={**state,'status':'SUPERSEDED'}
            if sample and decoders and sample['status']=='READY' and decoders['status']=='READY':
                if not state or state['status']=='SUPERSEDED':
                    from candidate_factory import redundant_sysmon
                    state=stage(report,'candidate_factory',lambda:redundant_sysmon(base,sample_id=sample['sample_id']))
                if state and state['status'] in ('CANDIDATE_NOT_TESTED','HOLD') and test_candidates:
                    path=base/'proposals/candidates'/state['id']/'attempts.json'
                    attempts=read_json(path) if path.exists() else {'attempts':0,'last':0}
                    if attempts['attempts']<3 and time.time()-attempts['last']>7200:
                        from candidate_test_engine import run
                        synchronized=stage(report,'lab_sync',lambda:advisory_cli(base,'lab_sync.py',['sync'],timeout=600))
                        attempts.update(attempts=attempts['attempts']+1,last=time.time());atomic(path,attempts)
                        tested=stage(report,'candidate_test',lambda:run(state['id'],base)) if synchronized else None
                        if tested:
                            history(base,state['id'],tested['status'])
                            state={**state,'status':tested['status']}
                if state and state['status']=='TESTED_PENDING_HUMAN_REVIEW':
                    def offer():
                        import approval_engine
                        policy=approval_engine.policy()
                        if policy.get('hook_installed') is not True:return {'status':'HOLD_EXTERNAL_BOT_PATCH_APPROVAL_REQUIRED'}
                        result={'id':state['id'],'status':'AWAITING_OPERATOR_REVIEW','scope':'No automatic consent messages; use Propozycje.'}
                        if result.get('status')=='REJECTED':atomic(base/'proposals/candidates'/state['id']/'state.json',{**state,'status':'REJECTED','time':now()})
                        return result
                    stage(report,'approval_offer',offer)
        def monitor():
            return {'assessment':monitor_cycle(base)['assessment']['status']}
        stage(report,'effectiveness',monitor)
        stage(report,'approval_history',lambda:approval_history(base))
        if report['status']=='OK':report['last_successful_cycle']=now()
        report['finished']=now();atomic(previous,report)
        from zabbix_metrics import collect
        metrics=stage(report,'zabbix_metrics',lambda:collect(base))
        if metrics:
            atomic(base/'reports/zabbix-metrics.json',metrics)
            export=Path('/var/lib/wazuh-auditor/metrics.json')
            if export.parent.is_dir():
                import grp,os
                atomic(export,metrics,mode=0o640,owner=(0,grp.getgrnam('zabbix').gr_gid))
        # Avoid duplicating the metrics payload inside pipeline history.
        if metrics:report['results'][-1]['detail']={'module_errors':metrics['module_errors'],'pending_proposals':metrics['pending_proposals']}
        atomic(previous,report)
        return report

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);p.add_argument('--no-candidate-tests',action='store_true');p.add_argument('mode',choices=['cycle'],default='cycle',nargs='?');a=p.parse_args()
    print(json.dumps(cycle(a.base,not a.no_candidate_tests)))

if __name__=='__main__':main()
