#!/usr/bin/env python3
"""Local, read-only noise profiling. No automatic exclusions or AI export."""
import argparse, datetime as dt, fcntl, json, os, sys, subprocess, re
from pathlib import Path
import alert_intelligence as ai
RULES=('200151','200152','200153')
FIELDS={'200151':('image','parentImage','user','commandLine'), '200152':('image','user','DestinationIp','destinationPort','protocol'), '200153':('image','user')}
def query(rid,start,end):
    fields=FIELDS[rid]
    aggs={f:ai.terms('data.eventdata.'+f,10) for f in fields if f!='commandLine'}
    # Command lines may contain credentials; do not persist or export them.
    aggs['hosts']=ai.terms('agent.name',5,images=ai.terms('data.eventdata.image',10,users=ai.terms('data.eventdata.user',3)))
    if rid=='200153':
        aggs['guid_present']={'filter':{'exists':{'field':'data.eventdata.processGuid'}},'aggs':{'unique_guid':{'cardinality':{'field':'data.eventdata.processGuid','precision_threshold':10000}}}}
        aggs['repeat_groups']=ai.terms('agent.name',5,guids={'terms':{'field':'data.eventdata.processGuid','size':10,'min_doc_count':2},'aggs':{'images':ai.terms('data.eventdata.image',3),'records':{'cardinality':{'field':'data.system.eventRecordID'}},'first':{'min':{'field':'timestamp'}},'last':{'max':{'field':'timestamp'}}}})
    return {'size':0,'track_total_hits':True,'timeout':'60s','query':{'bool':{'filter':[{'term':{'rule.id':rid}},{'range':{'timestamp':{'gte':start.isoformat(),'lt':end.isoformat()}}}]}},'aggs':aggs}
def dependencies():
    found={r:[] for r in RULES}
    # Conservative lexical inventory, not an effective rules tree.
    for root in (Path('/var/ossec/etc/rules'),Path('/var/ossec/ruleset/rules')):
        for p in root.rglob('*.xml'):
            text=re.sub(r'<!--.*?-->','',p.read_text(errors='replace'),flags=re.S)
            for m in re.finditer(r'<rule\b([^>]*)>(.*?)</rule\s*>',text,re.S):
                mid=re.search(r'\bid\s*=\s*[\"\'](\d+)[\"\']',m[1]);
                if not mid: continue
                for tag,value in re.findall(r'<(if_sid|if_matched_sid)\b[^>]*>(.*?)</\1\s*>',m[2],re.S):
                    for rid in RULES:
                        if rid in re.findall(r'\d+',value): found[rid].append({'rule_id':mid[1],'tag':tag,'file':str(p)})
    return found

def run(hours,notify):
    base=ai.BASE
    with (base/'database/noise-intelligence.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('Noise Intelligence already running'); return 0
        end=dt.datetime.now(ai.UTC).replace(minute=0,second=0,microsecond=0); start=end-dt.timedelta(hours=hours)
        deps=dependencies(); reports=[]
        for rid in RULES:
            print('Profiling',rid,flush=True)
            result=ai.search(query(rid,start,end)); total=result['hits']['total']
            if total['relation']!='eq': raise ValueError('Incomplete count')
            reports.append({'rule_id':rid,'count':total['value'],'query_ms':result['took'],'profile':result['aggregations'],'direct_dependencies':deps[rid],'status':'HOLD_MANUAL_REVIEW'})
        report={'version':'0.9','start':start.isoformat(),'end':end.isoformat(),'rules':reports,'scope':'Local alert aggregates; top buckets and cardinality estimates; repeated GUIDs do not prove duplicates. Direct numeric dependencies only; group, range and transitive dependencies not resolved. No suppression or AI export.'}
        dest=base/'reports'/f'noise-intelligence-{hours}h.json'; ai.atomic(dest,report)
        print(json.dumps({'report':str(dest),'rules':[{'id':r['rule_id'],'count':r['count'],'direct_dependencies':len(r['direct_dependencies'])} for r in reports]},indent=2))
        if notify:
            subprocess.run([sys.executable,str(base/'modules/notify.py'),'NOISE_INTELLIGENCE','INFO','Analiza szumu: '+', '.join(f"{r['rule_id']}: {r['count']}" for r in reports)+'. Wszystkie propozycje HOLD.'],timeout=30,check=True)
        return 0
if __name__=='__main__':
    os.umask(0o077); p=argparse.ArgumentParser(); p.add_argument('--hours',type=int,choices=[1,24],default=1); p.add_argument('--notify',action='store_true'); a=p.parse_args(); sys.exit(run(a.hours,a.notify))
