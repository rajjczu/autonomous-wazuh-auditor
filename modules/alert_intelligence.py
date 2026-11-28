#!/usr/bin/env python3
"""Read-only local alert statistics; no AI or raw alert export."""
import argparse, base64, datetime as dt, fcntl, json, os, ssl, subprocess, sys, tempfile
from pathlib import Path
import urllib.request
BASE=Path('/opt/wazuh-auditor')
CONFIG=Path('/etc/wazuh-auditor/indexer.json')
UTC=dt.timezone.utc
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def search(query):
    c=json.loads(CONFIG.read_text())
    if c['url']!='https://127.0.0.1:9200' or c['index_pattern']!='wazuh-alerts-4.x-*' or c['username']!='wazuh-auditor-ro':
        raise ValueError('Unexpected indexer configuration')
    ctx=ssl.create_default_context(cafile=c['ca_file'])
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    auth=base64.b64encode((c['username']+':'+c['password']).encode()).decode()
    req=urllib.request.Request(c['url']+'/'+c['index_pattern']+'/_search?allow_partial_search_results=false',data=json.dumps(query).encode(),headers={'Authorization':'Basic '+auth,'Content-Type':'application/json'},method='POST')
    with opener.open(req,timeout=180) as r: result=json.load(r)
    if result.get('timed_out') or result['_shards']['failed'] or result.get('terminated_early'): raise RuntimeError('Incomplete search')
    return result

def terms(field,size=20,**aggs):
    x={'terms':{'field':field,'size':size}}
    if aggs: x['aggs']=aggs
    return x

def query(hours,end):
    start=end-dt.timedelta(hours=hours)
    return {'size':0,'track_total_hits':True,'timeout':'60s','query':{'range':{'timestamp':{'gte':start.isoformat(),'lt':end.isoformat()}}},'aggs':{
      'rules':terms('rule.id',20,levels=terms('rule.level',16),hosts=terms('agent.name',5)),
      'decoders':terms('decoder.name',50),'hosts':terms('agent.name',30),
      'channels':terms('data.win.system.channel',20,events=terms('data.win.system.eventID',50)),
      'hourly':{'date_histogram':{'field':'timestamp','fixed_interval':'1h','min_doc_count':0}}}}

def summarize(result,hours,end):
    total=result['hits']['total']; a=result['aggregations']
    if total['relation']!='eq': raise ValueError('Non-exact total')
    n=total['value']; rules=[]
    for b in a['rules']['buckets']:
        count=b['doc_count']; share=round(100*count/n,2) if n else 0
        levels=[x['key'] for x in b['levels']['buckets']]
        rules.append({'rule_id':b['key'],'count':count,'share_percent':share,'levels':levels,'hosts':b['hosts']['buckets'],'candidate_for_noise_review':count/hours>=1000 and bool(levels) and max(levels)<=3})
    return {'version':'0.8','time':end.isoformat(),'hours':hours,'total':n,'query_ms':result['took'],'rule_count_error_upper_bound':a['rules'].get('doc_count_error_upper_bound'),'other_rule_documents':a['rules'].get('sum_other_doc_count'),'rules':rules,'decoders':a['decoders'],'hosts':a['hosts'],'windows_channels':a['channels'],'hourly':a['hourly']['buckets'],'scope':'Alert documents only; high volume is not proof of false positives; no production changes'}

def atomic(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(data,f,indent=2,ensure_ascii=False)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def run(hours,notify):
    with (BASE/'database/alert-intelligence.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('Alert Intelligence already running'); return 0
        end=dt.datetime.now(UTC).replace(minute=0,second=0,microsecond=0)
        dest=BASE/'reports'/f'alert-intelligence-{hours}h.json'
        history=BASE/'reports'/f'alert-intelligence-{hours}h-{end:%Y%m%dT%H%M%SZ}.json'
        if history.exists(): print('Window already collected:',history); return 0
        report=summarize(search(query(hours,end)),hours,end)
        previous= json.loads(dest.read_text()) if dest.exists() else None
        if previous and previous['time']!=report['time']:
            old=previous['total']; report['previous_snapshot']={'time':previous['time'],'total':old,'change_percent':round((report['total']-old)*100/old,2) if old else None,'note':'Rolling windows may overlap; not an anomaly verdict'}
        atomic(dest,report); atomic(history,report)
        candidates=[r for r in report['rules'] if r['candidate_for_noise_review']]
        print(json.dumps({'total':report['total'],'query_ms':report['query_ms'],'noise_review_candidates':candidates,'report':str(dest)},indent=2))
        if notify:
            msg=f'Alerty ({hours}h): {report["total"]}; kandydaci do analizy szumu: '+', '.join(f'{r["rule_id"]}: {r["count"]}' for r in candidates[:5])
            try: subprocess.run([sys.executable,str(BASE/'modules/notify.py'),'ALERT_INTELLIGENCE','INFO',msg],check=True,timeout=30)
            except (OSError,subprocess.SubprocessError): print('Notification failed',file=sys.stderr)
        return 0

if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--hours',type=int,choices=[1,24,168],default=24); p.add_argument('--notify',action='store_true'); a=p.parse_args()
    try: sys.exit(run(a.hours,a.notify))
    except Exception as e: print('Alert Intelligence failed:',type(e).__name__,getattr(e,'code',''),file=sys.stderr); sys.exit(1)
