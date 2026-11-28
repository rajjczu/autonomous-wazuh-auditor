#!/usr/bin/env python3
"""Read-only local SOC decision queue. No AI calls or production changes."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import tempfile

BASE = Path('/opt/wazuh-auditor')

def build(reports):
    tasks = []
    def add(key, priority, evidence, action):
        tasks.append(dict(id=key, priority=priority, evidence=evidence,
                          next_action=action, status='HOLD_MANUAL_REVIEW'))
    health = reports.get('health-intelligence-latest.json', {})
    checks = health.get('checks', {})
    for name, check in checks.items():
        if check.get('status') in ('WARN','CRITICAL','ERROR'):
            add('health:'+name, 'P1' if check['status'] in ('CRITICAL','ERROR') else 'P2',
                check.get('detail'), 'Verify locally; do not restart or modify automatically')
    vt = checks.get('virustotal_stats', {}).get('detail', {})
    if isinstance(vt, dict) and isinstance(vt.get('pending_hashes'), int):
        n = vt['pending_hashes']
        if n >= 450:
            add('vt:backlog', 'P2', {'pending_hashes':n,'requests_24h':vt.get('requests_24h'),
                'nominal_capacity_days':round(n/450,2)}, 'Inspect queue age, incoming rate and cache; retain quota')
    alerts = reports.get('alert-intelligence-24h.json', {})
    for rule in alerts.get('rules', []):
        if rule.get('candidate_for_noise_review') is True:
            add('noise:'+str(rule['rule_id']), 'P2', {'count':rule.get('count'),'share_percent':rule.get('share_percent')},
                'Inspect noise report, dependencies and regression tests before proposing exclusion')
    gap = reports.get('gap-analysis-latest.json', {})
    decoder=reports.get('decoder-intelligence-latest.json',{})
    if decoder.get('duplicates'):
        add('decoder:redundant-sysmon','P3',{'duplicate_groups':len(decoder['duplicates']),'parse_errors':len(decoder.get('parse_errors',[]))},
            'Use deterministic canonical-equality template, historical raw cases and sandbox rollback. Private XML requires human review.')
    for finding in reports.get('suppression-review-latest.json',{}).get('findings',[]):
        if finding.get('risk')=='BROAD_IDENTITY_CONTEXT_EXCEPTION':
            add('suppression:'+finding['rule_id'],'P2',{'risk':finding['risk'],'parents':finding['parent_ids']},'Review existing broad exception locally; verify dependent detections with negative tests; no automatic production changes.')
    # Channel checks already verified in alert report; no assumption of collection failure.
    channels = alerts.get('windows_channels', {}).get('buckets', [])
    if alerts and isinstance(channels,list):
        seen = {b.get('key') for b in channels}
        for channel in ('Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational'):
            if channel not in seen:
                add('telemetry:'+channel, 'P3', {'observed_in_alert_buckets':False}, 'Verify effective agent collection and endpoint policy')
    return sorted(tasks,key=lambda t:(t['priority'],t['id']))

NAMES = ['health-intelligence-latest.json','alert-intelligence-24h.json','noise-intelligence-24h.json','environment-intelligence-latest.json','gap-analysis-latest.json','detection-lab-latest.json','ai-latest.json','decoder-intelligence-latest.json','suppression-review-latest.json']

def run(base):
    now=dt.datetime.now(dt.timezone.utc)
    reports={}; sources={}
    for name in NAMES:
        p=base/'reports'/name
        try:
            age=max(0,(now.timestamp()-p.stat().st_mtime)/3600)
            limit=0.5 if name.startswith('health-') else 1 if name=='ai-latest.json' else 30
            if age>limit:
                sources[name]={'status':'STALE','age_hours':round(age,2)}; continue
            data=json.loads(p.read_text())
            if not isinstance(data,dict): raise ValueError('expected object')
            reports[name]=data
            sources[name]={'status':'OK','age_hours':round(age,2)}
        except (OSError,ValueError) as e:
            sources[name]={'status':'UNAVAILABLE','error':type(e).__name__}
    tasks=build(reports)
    for name,s in sources.items():
        if s['status']!='OK':
            tasks.append({'id':'report:'+name,'priority':'P2','evidence':s,'next_action':'Verify report producer','status':'HOLD_MANUAL_REVIEW'})
    tasks.sort(key=lambda t:(t['priority'],t['id']))
    result={'version':'1.5','time':now.isoformat(),'sources':sources,'tasks':tasks,'scope':'Local advisory queue only; no task execution, no AI, no production changes'}
    out=base/'reports'/'decision-engine-latest.json'
    fd,tmp=tempfile.mkstemp(dir=out.parent,prefix='.decision-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(result,f,indent=2,ensure_ascii=False)
        os.replace(tmp,out)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print(json.dumps({'report':str(out),'tasks':[{'id':t['id'],'priority':t['priority']} for t in tasks]},indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--base',type=Path,default=BASE); args=p.parse_args(); run(args.base)
