#!/usr/bin/env python3
"""Local, read-only evidence classification; no production suppression."""
import argparse, collections, datetime, json, os, tempfile
from pathlib import Path

IDENTITY = ('agent.id','data.system.computer','data.system.channel','data.system.eventID','data.system.eventRecordID','data.system.systemTime')
PROCESS = ('agent.id','data.system.computer','data.system.channel','data.eventdata.image','data.eventdata.processGuid','data.eventdata.processId')

def groups(events, fields):
    out=collections.defaultdict(list)
    for e in events:
        key=tuple(e.get(f) for f in fields)
        if all(isinstance(v,str) and v not in ('','-') for v in key): out[key].append(e)
    return out

def analyze(data):
    events=data['events']
    if data['rule_id']!='200153' or not isinstance(events,list) or len(events)!=data['sample_count'] or not 0<len(events)<=500: raise ValueError('Invalid evidence sample')
    if any(e.get('rule.id')!='200153' or e.get('data.system.eventID')!='5' for e in events): raise ValueError('Unexpected event type')
    repeated=[]; distinct=[]
    for key, rows in groups(events,IDENTITY).items():
        if len(rows)>1:
            payloads={json.dumps({k:v for k,v in e.items() if k!='timestamp'},sort_keys=True) for e in rows}
            repeated.append({'identity':dict(zip(IDENTITY,key)), 'count':len(rows),'classification':'SAME_SELECTED_FIELDS' if len(payloads)==1 else 'IDENTITY_PAYLOAD_CONFLICT','alert_timestamps':[e.get('timestamp') for e in rows]})
    for key, rows in groups(events,PROCESS).items():
        ids=sorted({e['data.system.eventRecordID'] for e in rows if e.get('data.system.eventRecordID') not in (None,'','-')})
        if len(ids)>1: distinct.append({'process':dict(zip(PROCESS,key)), 'count':len(rows),'distinct_record_ids':ids,'users':sorted({str(e.get('data.eventdata.user')) for e in rows}),'classification':'DISTINCT_SOURCE_RECORDS'})
    return {'version':'2.3-preflight','time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'evidence_time':data.get('time'),'sample_count':len(events),'repeated_identity_groups':repeated,'repeated_process_groups':distinct,'status':'HOLD','deployment_allowed':False,'xml_generated':False,'blockers':['SAMPLE_NOT_REPRESENTATIVE','RAW_EVENT_COMPARISON_REQUIRED','BEHAVIOR_NOT_VERIFIED','ISOLATED_REGRESSION_REQUIRED'],'next_checks':['Compare full original records locally for repeated source identities; inspect duplicate log collection paths.','For distinct source records verify Sysmon generation and process lifecycle on endpoint.','Do not suppress by image or GUID alone.']}

def analyze_raw(cases):
    import re
    from auditor_common import canonical,sha
    raw_groups=collections.defaultdict(list);process_groups=collections.defaultdict(list);categories=collections.Counter()
    required={'1':('image','processGuid','user','parentImage'),'3':('image','processGuid','user','DestinationIp','destinationPort'),'5':('image','processGuid','user')}
    for c in cases:
        raw_groups[c['full_log_sha256']].append(c)
        metadata=c.get('metadata',{});system=metadata.get('system') or {};data=metadata.get('eventdata') or {}
        process=(str(metadata.get('agent')),str(system.get('computer')),data.get('processGuid'),data.get('processId'))
        if all(x not in (None,'','-') for x in process):process_groups[process].append(c)
        missing=[f for f in required[c['event_id']] if data.get(f) in (None,'','-')]
        if missing:categories['DECODING_OR_TELEMETRY_GAP_HYPOTHESIS']+=1
        elif re.search(r'(?i)(?:\s-enc(?:odedcommand)?\b|/dev/tcp/|\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b)',str(data.get('commandLine',''))):categories['POTENTIALLY_DANGEROUS']+=1
        else:categories['TELEMETRY_CONTEXT_UNVERIFIED']+=1
    records=[]
    for key,rows in raw_groups.items():
        if len(rows)>1:
            identity={c['source_record_sha256'] for c in rows}
            records.append({'event_sha256':key,'count':len(rows),'classification':'IDENTICAL_SOURCE_RECORDS' if len(identity)==1 else 'POSSIBLE_TRANSPORT_REPLAY_REQUIRES_SOURCE_PROOF'})
    distinct=0
    for rows in process_groups.values():
        ids={str(c['metadata'].get('system',{}).get('eventRecordID')) for c in rows}
        if len(ids)>1:distinct+=1
    return {'version':'2.5.0','sample_count':len(cases),'classifications':dict(categories),'raw_repeat_groups':records,
            'same_process_distinct_record_groups':distinct,'false_positives_confirmed':0,'normal_behavior_confirmed':0,
            'status':'HOLD','deployment_allowed':False,'suppression_generated':False,
            'available_safe_template':'remove-identical-sysmon-v1 via candidate_factory; requires canonical equality and full sandbox tests',
            'blockers':['HISTORICAL_SAMPLE_NOT_CURRENT','BENIGNNESS_NOT_PROVEN','FALSE_POSITIVES_REQUIRE_HUMAN_LABELS','NO_SUPPRESSION_FROM_PATH_USER_OR_GUID_ALONE']}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--raw-sample'); p.add_argument('--input',type=Path,default=Path('/opt/wazuh-auditor/proposals/evidence-200153-latest.json')); p.add_argument('--output',type=Path,default=Path('/opt/wazuh-auditor/proposals/candidate-generator-latest.json')); a=p.parse_args()
    if a.raw_sample:
        from raw_evidence_collector import load_cases
        from auditor_common import BASE,atomic
        cases,_=load_cases(BASE,a.raw_sample);report=analyze_raw(cases);atomic(a.output,report);print(json.dumps(report));return
    if a.input.stat().st_size>8*1024*1024: raise ValueError('Input too large')
    if a.input.resolve()==a.output.resolve(): raise ValueError('Output must differ from input')
    report=analyze(json.loads(a.input.read_text())); os.umask(0o077)
    with tempfile.NamedTemporaryFile(mode='w',dir=a.output.parent,delete=False) as f:
        tmp=Path(f.name); json.dump(report,f,indent=2)
    try: os.replace(tmp,a.output)
    finally: tmp.unlink(missing_ok=True)
    print(json.dumps({'report':str(a.output),'sample_count':report['sample_count'],'repeated_identity_groups':len(report['repeated_identity_groups']),'repeated_process_groups':len(report['repeated_process_groups']),'status':'HOLD','xml_generated':False},indent=2))
if __name__=='__main__': main()
