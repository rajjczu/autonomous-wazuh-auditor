#!/usr/bin/env python3
"""Read-only local health checks; no AI, no repair, no raw logs in reports."""
import argparse, datetime as dt, json, os, re, shutil, socket, subprocess, time, tempfile, fcntl
from pathlib import Path
BASE=Path('/opt/wazuh-auditor'); REPORT=BASE/'reports'; UTC=dt.timezone.utc

def run(args,timeout=15):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if p.returncode: raise RuntimeError('command exit '+str(p.returncode))
    return p.stdout

def check(name,fn,results):
    try:
        status, detail=fn(); results[name]={'status':status,'detail':detail}
    except Exception as e:
        results[name]={'status':'UNKNOWN','detail':type(e).__name__}

def service(name):
    state=run(['systemctl','show',name,'-p','ActiveState','--value']).strip()
    return ('OK' if state=='active' else 'CRITICAL',state)

def cpu():
    def sample(): return list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    a=sample(); time.sleep(5); b=sample(); delta=[y-x for x,y in zip(a,b)]; total=sum(delta)
    if total<=0 or min(delta)<0: raise ValueError('invalid CPU sample')
    v=round(100*delta[4]/total,1)
    return ('CRITICAL' if v>=60 else 'WARN' if v>=30 else 'OK',{'iowait_percent':v,'sample_seconds':5})

def mitre():
    p=Path('/var/ossec/logs/ossec.log'); now=dt.datetime.now(); cutoff=now-dt.timedelta(minutes=10)
    with p.open('rb') as f:
        size=f.seek(0,2); f.seek(max(0,size-2*1024*1024)); raw=f.read().decode(errors='replace')
    lines=raw.splitlines(); times=[]; ids=[]
    for line in lines:
        try: stamp=dt.datetime.strptime(line[:19],'%Y/%m/%d %H:%M:%S')
        except ValueError: continue
        times.append(stamp)
        if cutoff<=stamp<=now and 'wazuh-analysisd:' in line:
            m=re.search(r"Mitre Technique ID '([^']+)' not found in database",line)
            if m: ids.append(m[1])
    complete=size<=2*1024*1024 or bool(times and min(times)<=cutoff)
    return ('WARN' if ids else 'OK' if complete else 'UNKNOWN',{'warnings':len(ids),'techniques':sorted(set(ids)),'window_minutes':10,'complete_tail':complete})

def socket_check():
    p='/var/ossec/queue/db/wdb'
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(3); s.connect(p)
    return 'OK','socket accepts connection; protocol not tested'

def disk():
    d=shutil.disk_usage('/var/ossec'); v=round(100*d.used/d.total,1)
    return ('CRITICAL' if v>=98 else 'WARN' if v>=95 else 'OK',{'used_percent':v,'free_gib':round(d.free/2**30,2)})

def memory():
    m={k:int(v.split()[0]) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())}
    v=round(100*m['MemAvailable']/m['MemTotal'],1)
    return ('CRITICAL' if v<5 else 'WARN' if v<10 else 'OK',{'available_percent':v,'swap_used_mib':round((m['SwapTotal']-m['SwapFree'])/1024)})

def freshness(name,hours):
    p=REPORT/name; age=round((time.time()-p.stat().st_mtime)/3600,2)
    return ('WARN' if age>hours else 'OK',{'age_hours':age,'limit_hours':hours})

def lab():
    obj=json.loads((REPORT/'detection-lab-latest.json').read_text()); rows=obj['results']; bad=sum(r['status']!='PASS' for r in rows)
    if not rows: raise ValueError('empty tests')
    return ('WARN' if bad else 'OK',{'tests':len(rows),'not_passed':bad,'warnings':sum(len(r.get('warnings',[])) for r in rows)})

def agents():
    out=run(['/var/ossec/bin/agent_control','-l']); states=[]
    for line in out.splitlines():
        if re.match(r'\s*ID: \d+,',line): states.append(line.rsplit(',',1)[-1].strip())
    if not states: raise ValueError('no agents parsed')
    counts={s:states.count(s) for s in sorted(set(states))}
    return ('WARN' if any(s not in ('Active','Active/Local') for s in states) else 'OK',counts)

def vt():
    obj=json.loads(run(['/var/ossec/integrations/custom-virustotal','--stats'],20))
    return 'OK',{k:obj[k] for k in ('pending_events','pending_hashes','requests_60s','requests_24h','cache_entries_valid') if k in obj}

def atomic(path,obj):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        tmp=Path(f.name); json.dump(obj,f,indent=2); f.write('\n')
    os.replace(tmp,path)

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--notify',action='store_true'); a=ap.parse_args(); os.umask(0o077)
    REPORT.mkdir(parents=True,exist_ok=True)
    with (REPORT/'health.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        results={}
        for name in ('wazuh-manager','wazuh-indexer','wazuh-dashboard','filebeat','custom-virustotal'):
            check(name,lambda n=name:service(n),results)
        for n,fn in [('iowait',cpu),('memory',memory),('disk',disk),('mitre',mitre),('wdb_socket',socket_check),('agents',agents),('virustotal_stats',vt),('detection_lab',lab)]: check(n,fn,results)
        for n,h in [('v04-latest.json',30),('alert-intelligence-24h.json',30),('noise-intelligence-24h.json',30),('environment-intelligence-latest.json',30),('gap-analysis-latest.json',30),('detection-lab-latest.json',30),('ai-latest.json',1)]: check(n,lambda n=n,h=h:freshness(n,h),results)
        report={'version':'1.4','time':dt.datetime.now(UTC).isoformat(),'checks':results,'scope':'Local checks only; no indexer health API, ingest lag or AI API probe; VT counts informational'}
        atomic(REPORT/'health-intelligence-latest.json',report); print(json.dumps(report,indent=2))
        if a.notify:
            statepath=REPORT/'health-notified.json'
            try: old=json.loads(statepath.read_text())
            except FileNotFoundError: old={}
            current={k:v['status'] for k,v in results.items()}
            changes=[f'{k}: {old.get(k,"INITIAL")} -> {s}' for k,s in current.items() if old.get(k)!=s and (s!='OK' or k in old)]
            changes=[x for x in changes if not x.startswith(('iowait:','memory:','disk:'))]
            if changes:
                from notify import notify
                if not notify('Health Intelligence','\n'.join(x+': '+json.dumps(results[x.split(':',1)[0]]['detail'],ensure_ascii=False)[:500] for x in changes),'WARNING' if any(s!='OK' for s in current.values()) else 'INFO'):
                    return 1
            atomic(statepath,current)
    return 0
if __name__=='__main__': raise SystemExit(main())
