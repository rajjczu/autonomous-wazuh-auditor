#!/usr/bin/env python3
"""Bounded, local advisory diagnostic executor. No production writes or AI calls."""
import argparse, datetime as dt, fcntl, json, os, sqlite3, tempfile, time
from pathlib import Path
BASE=Path('/opt/wazuh-auditor')
UTC=dt.timezone.utc

def read_report(base,name,hours):
    p=base/'reports'/name
    age=(time.time()-p.stat().st_mtime)/3600
    if not -0.02 <= age <= hours: raise ValueError('Report stale or future dated: '+name)
    return json.loads(p.read_text())

def ro(path):
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA query_only=ON')
    return db

def atomic(p,obj):
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.executor-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(obj,f,indent=2,ensure_ascii=False)
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def diagnose(key,base,vtpath):
    if key in ('suppression:230007','suppression:230010','suppression:230011'):
        report=read_report(base,'suppression-review-latest.json',30)
        findings=[row for row in report['findings'] if row['rule_id']==key.split(':')[1]]
        return {'evidence':findings,'recommendation':'Private local review and isolated negative tests required. Do not remove or widen production exceptions automatically.'}
    if key=='decoder:redundant-sysmon':
        report=read_report(base,'decoder-intelligence-latest.json',30)
        return {'evidence':{'duplicates':len(report['duplicates']),'parse_errors':len(report['parse_errors'])},'recommendation':'Deterministic decoder candidate and isolated tests; no private XML sent to AI; human approval required.'}
    def health(): return read_report(base,'health-intelligence-latest.json',0.5)['checks']
    if key=='health:iowait':
        return {'evidence':health()['iowait'],'recommendation':'Known storage issue: observe only; no restart or disk benchmark.'}
    if key=='health:mitre':
        h=health(); lab=read_report(base,'detection-lab-latest.json',30)
        return {'evidence':{'mitre':h['mitre'],'socket':h['wdb_socket'],'lab_warnings':[{'name':r['name'],'warnings':r.get('warnings',[])} for r in lab['results'] if r.get('warnings')]},'recommendation':'Review Wazuh DB initialization during approved maintenance; do not edit MITRE database.'}
    if key=='health:agents':
        e=read_report(base,'environment-intelligence-latest.json',30)
        return {'evidence':{'current_counts':health()['agents'],'inventory_time':e['time'],'inactive_inventory':[a for a in e['agents'] if a['status'] not in ('Active','Active/Local')]},'recommendation':'Verify whether inactive agents are still required; no deletion.'}
    if key=='vt:backlog':
        h=health()['virustotal_stats']; d=h['detail']; n=d['pending_hashes']
        with ro(vtpath) as db:
            count,oldest=db.execute('SELECT COUNT(*), MIN(created) FROM pending').fetchone()
        return {'evidence':{'stats':d,'queue_events_now':count,'oldest_age_hours':round(max(0,time.time()-oldest)/3600,2) if oldest is not None else None,'nominal_days':round(n/450,2)},'recommendation':'Review FIM scope and incoming rate; keep existing API quota and queue.'}
    if key in ('noise:200151','noise:200152','noise:200153'):
        r=read_report(base,'noise-intelligence-24h.json',30)
        row=next(x for x in r['rules'] if x['rule_id']==key.split(':')[1]); p=row['profile']; guid=p.get('guid_present',{})
        return {'evidence':{'window_end':r['end'],'count':row['count'],'top_images':p.get('image',{}),'top_parents':p.get('parentImage',{}),'top_users':p.get('user',{}),'guid_estimate':guid,'direct_dependencies':row['direct_dependencies']},'recommendation':'Review narrow behavior-specific exclusions only after full dependency and regression checks. Repeated GUIDs are not proof of duplicate alerts.'}
    if key in ('telemetry:Microsoft-Windows-PowerShell/Operational','telemetry:Microsoft-Windows-Windows Defender/Operational'):
        channel=key.split(':',1)[1]; e=read_report(base,'environment-intelligence-latest.json',30); a=read_report(base,'alert-intelligence-24h.json',30)
        configured=[{'path':c['path'],'filtered':l.get('filtered')} for c in e['configuration_inventory'] for b in c['blocks'] for l in b['localfiles'] if l.get('channel','').casefold()==channel.casefold()]
        observed=[b for b in a['windows_channels']['buckets'] if b['key'].casefold()==channel.casefold()]
        return {'evidence':{'central_config_matches':configured,'alert_buckets':observed,'inventory_errors':e.get('errors',[])},'recommendation':'Verify effective Windows agent configuration and endpoint event generation. Absence in alerts is not absence of ingestion.'}
    from adaptive_agent import enabled as adaptive_enabled
    if adaptive_enabled(base):return {'evidence':{'adaptive_engine':'PENDING_OR_RUNNING'},'recommendation':'Adaptive investigation accepts this task without a fixed task-id recipe; see adaptive-agent-latest.json.'}
    return None

def run(base,limit,vtpath):
    folder=base/'reports'; dest=folder/'task-executor-latest.json'; statepath=folder/'task-executor-state.json'
    with (folder/'task-executor.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=json.loads(statepath.read_text()) if statepath.exists() else {}
        with ro(base/'database/tasks.db') as db:
            rows=[dict(x) for x in db.execute("SELECT id,priority,last_seen FROM tasks WHERE status='OPEN' AND present=1 ORDER BY priority,id")]
        results=[]; current=time.time()
        # Cooldown prevents persistent P1 from starving other tasks.
        for row in rows:
            key=row['id']; prev=state.get(key,{}); delay=3600 if prev.get('status')=='ERROR' else 21600
            if current-prev.get('epoch',0)<delay: continue
            if not -60 <= current-dt.datetime.fromisoformat(row['last_seen']).timestamp() <= 1800: continue
            if len(results)>=limit: break
            try:
                data=diagnose(key,base,vtpath)
                result={'id':key,'priority':row['priority'],'status':'HOLD_MANUAL_REVIEW' if data else 'UNSUPPORTED','diagnosis':data}
            except Exception as exc:
                result={'id':key,'priority':row['priority'],'status':'ERROR','error_type':type(exc).__name__}
            result['time']=dt.datetime.now(UTC).isoformat(); results.append(result)
            state[key]={'epoch':time.time(),'status':result['status'],'result':result}
            atomic(statepath,state)
        report={'version':'1.7','time':dt.datetime.now(UTC).isoformat(),'processed':len(results),'results':results,'scope':'Local advisory diagnostics only; no automatic resolution, no AI or production changes'}
        atomic(dest,report)
        print(json.dumps({'report':str(dest),'results':[{'id':r['id'],'status':r['status']} for r in results]},indent=2))
        return report

if __name__=='__main__':
    os.umask(0o077); p=argparse.ArgumentParser(); p.add_argument('--base',type=Path,default=BASE); p.add_argument('--limit',type=int,choices=range(1,4),default=3); a=p.parse_args(); run(a.base,a.limit,Path('/var/ossec/var/db/custom-virustotal/queue.db'))
