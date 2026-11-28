"""Local multi-signal monitoring. Alert reduction alone is never a success verdict."""
import argparse
import collections
import datetime as dt
import json
from pathlib import Path
import time

from auditor_common import BASE,atomic,now,read_json

def manager_diagnostics(path=Path('/var/ossec/logs/ossec.log')):
    import os,re
    limit=1024*1024;current=dt.datetime.now();cutoff=current-dt.timedelta(minutes=10)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        size=stream.seek(0,2);stream.seek(max(0,size-limit));raw=stream.read(limit)
    stamps=[];errors=warnings=0
    for line in raw.decode(errors='replace').splitlines()[-5000:]:
        try:stamp=dt.datetime.strptime(line[:19],'%Y/%m/%d %H:%M:%S')
        except ValueError:continue
        stamps.append(stamp)
        if cutoff<=stamp<=current:
            errors+=bool(re.search(r'\b(?:ERROR|CRITICAL|FATAL)(?:\s*\(\d+\))?:',line))
            warnings+=bool(re.search(r'\bWARNING(?:\s*\(\d+\))?:',line))
    return {'errors':errors,'warnings':warnings,'window_seconds':600,'bytes_read':len(raw),
            'complete':size<=limit or bool(stamps and min(stamps)<=cutoff)}

def resources(delay=0.2):
    def cpu():return list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    before=cpu();time.sleep(delay);after=cpu();delta=[b-a for a,b in zip(before,after)];total=sum(delta)
    if min(delta)<0 or total<=0:raise ValueError('INVALID_CPU_SAMPLE')
    memory={k:int(v.split()[0]) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())}
    return {'cpu_busy_percent':round(100*(total-delta[3]-delta[4])/total,2),'iowait_percent':round(100*delta[4]/total,2),
            'memory_available_percent':round(100*memory['MemAvailable']/memory['MemTotal'],2),'sample_seconds':delay}

def live_window(minutes=5):
    if minutes not in (5,15):raise ValueError('INVALID_WINDOW')
    import alert_intelligence as alerts
    end=dt.datetime.now(dt.timezone.utc).replace(second=0,microsecond=0)
    start=end-dt.timedelta(minutes=minutes)
    query={'size':20,'track_total_hits':True,'timeout':'10s','sort':[{'timestamp':'desc'}],
           '_source':['timestamp','data.system.systemTime'],
           'query':{'range':{'timestamp':{'gte':start.isoformat(),'lt':end.isoformat()}}},
           'aggs':{'rules':{'terms':{'field':'rule.id','size':50}},'decoders':{'terms':{'field':'decoder.name','size':30}},
                   'latest':{'max':{'field':'timestamp'}},'levels':{'terms':{'field':'rule.level','size':16}}}}
    response=alerts.search(query)
    if response['hits']['total']['relation']!='eq':raise ValueError('INCOMPLETE_COUNT')
    a=response['aggregations'];delays=[]
    for hit in response['hits']['hits']:
        row=hit['_source'];event=row.get('data',{}).get('system',{}).get('systemTime')
        try:
            alert_time=dt.datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
            event_time=dt.datetime.fromisoformat(event.replace('Z','+00:00'))
            delay=(alert_time-event_time).total_seconds()
            if 0<=delay<86400:delays.append(delay)
        except (ValueError,TypeError,AttributeError):pass
    return {'start':start.isoformat(),'end':end.isoformat(),'duration_seconds':minutes*60,'total':response['hits']['total']['value'],
            'rules':{str(b['key']):b['doc_count'] for b in a['rules']['buckets']},'rule_bucket_error':a['rules'].get('doc_count_error_upper_bound'),
            'other_rule_documents':a['rules'].get('sum_other_doc_count'),
            'decoders':{str(b['key']):b['doc_count'] for b in a['decoders']['buckets']},
            'indexer_query_ms':response['took'],'indexer_failed_shards':response['_shards']['failed'],
            'latest_alert_age_seconds':(end.timestamp()-a['latest']['value']/1000) if a['latest']['value'] is not None else None,
            'event_delay_sample_count':len(delays),'event_delay_max_seconds':max(delays) if delays else None,
            'delay_scope':'At most 20 Sysmon source timestamps; endpoint clock skew and sampling can bias this estimate.'}

def evaluate(before,after,dependent_ids=()):
    blockers=[];risks=[]
    a=before.get('window');b=after.get('window')
    if not a or not b or a.get('duration_seconds')!=b.get('duration_seconds'):blockers.append('COMPARABLE_WINDOWS_REQUIRED')
    if a and b:
        if a['end']>b['start']:blockers.append('OVERLAPPING_WINDOWS')
        if a.get('other_rule_documents') or b.get('other_rule_documents') or a.get('rule_bucket_error') or b.get('rule_bucket_error'):blockers.append('INCOMPLETE_RULE_DISTRIBUTION')
        for rid in dependent_ids:
            if a.get('rules',{}).get(rid,0)>0 and not b.get('rules',{}).get(rid):risks.append('DEPENDENT_DETECTION_NOT_OBSERVED:'+rid)
        for decoder,n in a.get('decoders',{}).items():
            if n>0 and not b.get('decoders',{}).get(decoder):risks.append('TELEMETRY_NOT_OBSERVED:'+decoder)
        if b.get('indexer_failed_shards'):risks.append('INDEXER_SHARD_FAILURE')
        if a.get('event_delay_max_seconds') is not None and b.get('event_delay_max_seconds') is not None and b['event_delay_max_seconds']>max(30,a['event_delay_max_seconds']*3):risks.append('PROCESSING_DELAY_INCREASED')
    for name in ('wazuh-manager','wdb_socket','mitre'):
        health=after.get('health',{}).get(name,{})
        if health.get('status') in ('CRITICAL','ERROR','UNKNOWN'):risks.append('MANAGER_HEALTH:'+name)
    if after.get('resources',{}).get('memory_available_percent',100)<5:risks.append('MEMORY_PRESSURE')
    old=before.get('manager_diagnostics',{});new=after.get('manager_diagnostics',{})
    if not new.get('complete'):blockers.append('MANAGER_LOG_WINDOW_INCOMPLETE')
    if old.get('complete') and new.get('complete') and new['errors']>max(3,old['errors']*2):risks.append('MANAGER_ERRORS_INCREASED')
    for key,high,baseline,label in [('iowait_percent',80,40,'NEW_IO_PRESSURE'),('cpu_busy_percent',90,50,'NEW_CPU_PRESSURE')]:
        if before.get('resources',{}).get(key,100)<baseline and after.get('resources',{}).get(key,0)>=high:risks.append(label)
    # Even complete aggregates cannot prove preservation of detections without controlled test events.
    blockers.append('CONTROLLED_POST_DEPLOYMENT_DETECTION_CHECKS_REQUIRED')
    return {'status':'ROLLBACK_REVIEW_REQUIRED' if risks else 'HOLD','risks':risks,'blockers':blockers,
            'scope':'No automatic rollback or success verdict from falling alert counts.'}

def capture(base=BASE,live=False):
    result={'version':'2.5.0','time':now(),'resources':resources(),'health':{}}
    try:result['manager_diagnostics']=manager_diagnostics()
    except (OSError,ValueError):result['manager_diagnostics']={'complete':False,'status':'UNAVAILABLE'}
    try:
        h=read_json(base/'reports/health-intelligence-latest.json')
        result['health_time']=h['time'];result['health']={k:v for k,v in h['checks'].items() if k in ('wazuh-manager','wdb_socket','mitre','disk','memory')}
    except (OSError,ValueError,KeyError):result['health_status']='UNAVAILABLE'
    if live:result['window']=live_window()
    else:result['window_status']='NOT_QUERIED_RESOURCE_CONSERVATION'
    previous=base/'reports/effectiveness-latest.json'
    if previous.exists():result['assessment']=evaluate(read_json(previous),result)
    else:result['assessment']={'status':'HOLD','blockers':['NO_PREVIOUS_SNAPSHOT','NO_PRODUCTION_DEPLOYMENT']}
    atomic(previous,result)
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);p.add_argument('--live',action='store_true');a=p.parse_args()
    print(json.dumps(capture(a.base,a.live)))

if __name__=='__main__':main()
