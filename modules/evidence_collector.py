#!/usr/bin/env python3
"""Bounded local evidence collection. No raw logs, command lines, AI or rule writes."""
import argparse, collections, datetime as dt, fcntl, json, os, sys
from pathlib import Path

IDS=('200151','200152','200153')
COMMON=('image','user','processGuid','processId')
EXTRA={'200151':('parentImage','parentProcessGuid','parentProcessId'),
       '200152':('DestinationIp','destinationPort','sourceIp','sourcePort','protocol','initiated'),
       '200153':()}

def fields(rid):
    return ('timestamp','agent.id','agent.name','rule.id','data.system.eventID',
            'data.system.eventRecordID','data.system.systemTime','data.system.channel',
            'data.system.computer','data.system.threadID')+tuple('data.eventdata.'+x for x in COMMON+EXTRA[rid])

def query(rid,end,minutes,size):
    return {'size':size,'track_total_hits':False,'timeout':'15s','_source':list(fields(rid)),
            'sort':[{'timestamp':{'order':'desc'}}], 'query':{'bool':{'filter':[
                {'term':{'rule.id':rid}}, {'range':{'timestamp':{'gte':(end-dt.timedelta(minutes=minutes)).isoformat(),'lt':end.isoformat()}}}]}}}

def get(obj,path):
    for part in path.split('.'):
        if not isinstance(obj,dict): return None
        obj=obj.get(part)
    return obj if isinstance(obj,(str,int,float,bool)) else None

def summarize(rid,response,size):
    if response.get('timed_out') or response.get('terminated_early') or response['_shards']['failed']:
        raise ValueError('Incomplete search')
    rows=[]; missing=collections.Counter(); combos=collections.Counter(); identities=collections.Counter()
    for hit in response['hits']['hits'][:size]:
        s=hit['_source']
        if str(get(s,'rule.id'))!=rid: raise ValueError('Unexpected rule ID')
        row={k:get(s,k) for k in fields(rid)}
        for k,v in row.items():
            if v is None or v=='': missing[k]+=1
        combo=tuple(row[k] for k in ('agent.name','data.eventdata.image','data.eventdata.user')+tuple('data.eventdata.'+x for x in EXTRA[rid] if x in ('parentImage','DestinationIp','destinationPort','protocol')))
        combos[combo]+=1
        identity=tuple(row[k] for k in ('agent.id','data.system.channel','data.system.eventRecordID','data.system.systemTime'))
        if all(x not in (None,'','-') for x in identity): identities[identity]+=1
        rows.append(row)
    return {'rule_id':rid,'sample_count':len(rows),'missing_fields':dict(missing),
            'joint_fields':['agent.name','data.eventdata.image','data.eventdata.user']+['data.eventdata.'+x for x in EXTRA[rid] if x in ('parentImage','DestinationIp','destinationPort','protocol')],
            'joint_counts':[{'values':list(k),'count':v} for k,v in combos.most_common(20)],
            'repeated_record_identity_groups':sum(v>1 for v in identities.values()),'events':rows,
            'status':'HOLD','blockers':['SAMPLE_NOT_REPRESENTATIVE','BEHAVIOR_NOT_VERIFIED','ISOLATED_REGRESSION_REQUIRED'],
            'scope':'Recent bounded sample, not a random sample or full count. Repeated record identities do not establish duplication. Command lines intentionally excluded.'}

def main():
    import alert_intelligence as ai
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--rule',choices=IDS,default='200153'); p.add_argument('--minutes',type=int,choices=(5,15,30,60),default=15); p.add_argument('--size',type=int,choices=(20,50,100),default=50); a=p.parse_args()
    dest=ai.BASE/'proposals'/f'evidence-{a.rule}-latest.json'
    with (ai.BASE/'database/evidence-collector.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('{"status":"BUSY"}'); return 0
        end=dt.datetime.now(dt.timezone.utc)
        result=summarize(a.rule,ai.search(query(a.rule,end,a.minutes,a.size)),a.size)
        result.update(version='2.2',time=end.isoformat(),window_start=(end-dt.timedelta(minutes=a.minutes)).isoformat(),window_end=end.isoformat(),deployment_allowed=False)
        ai.atomic(dest,result)
        print(json.dumps({'report':str(dest),'rule_id':a.rule,'sample_count':result['sample_count'],'missing_fields':result['missing_fields'],'joint_groups_shown':len(result['joint_counts']),'status':'HOLD'},indent=2)); return 0

if __name__=='__main__':
    try: sys.exit(main())
    except Exception as e: print('Evidence Collector failed:',type(e).__name__,getattr(e,'code',''),file=sys.stderr); sys.exit(1)
