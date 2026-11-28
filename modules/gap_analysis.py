#!/usr/bin/env python3
"""Read-only mapping inventory, not a detection efficacy assessment."""
import argparse
import collections
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

BASE = Path('/opt/wazuh-auditor')
UTC = dt.timezone.utc


def classify(official, local, definitions):
    mappings = collections.defaultdict(list)
    for rule in definitions:
        for tid in set(rule['mitre']):
            mappings[tid].append(rule)
    rows = []
    for tid, obj in sorted(official.items()):
        if obj['revoked'] or obj['deprecated']:
            continue
        rules = mappings[tid]
        positive = [r for r in rules if r['level'] is not None and r['level'] > 0]
        status = ('NO_RULE_MAPPING' if not rules else
                  'MAPPED' if positive else 'NO_POSITIVE_LEVEL_MAPPING')
        local_obj = local.get(tid)
        rows.append({'id':tid, 'name':obj['name'], 'status':status,
                     'local_status':('LOCAL_DB_MISSING' if local_obj is None else
                         'LOCAL_DB_INACTIVE' if local_obj['revoked'] or local_obj['deprecated'] else 'VALID'),
                     'rule_ids':sorted({r['id'] for r in rules}),
                     'positive_level_rule_ids':sorted({r['id'] for r in positive}),
                     'assessment':'CONTEXT_REQUIRED'})
    return rows


def inventory(core):
    definitions, errors = [], []
    for dirname in ('ruleset/rules', 'etc/rules'):
        for path in sorted((core.WAZUH / dirname).glob('*.xml')):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                root = core.fragment(path)
            except (ValueError, OSError, core.ET.ParseError) as exc:
                errors.append({'file':str(path), 'error':type(exc).__name__})
                continue
            for rule in root.iter('rule'):
                level = rule.get('level','')
                definitions.append({'id':rule.get('id',''), 'file':str(path),
                    'level':int(level) if level.isdigit() else None,
                    'mitre':[(n.text or '').strip() for n in rule.findall('./mitre/id')]})
    if not definitions:
        raise ValueError('Empty rule inventory')
    return definitions, errors


def telemetry(env, now):
    evidence = env.get('alert_evidence', {})
    stamp = dt.datetime.fromisoformat(evidence['time'].replace('Z','+00:00'))
    age = (now-stamp).total_seconds()/3600
    channels = evidence['windows_channels']['buckets']
    observed = {b['key']:b['doc_count'] for b in channels}
    checks = []
    for name in ('Security','Microsoft-Windows-Sysmon/Operational',
                 'Microsoft-Windows-PowerShell/Operational',
                 'Microsoft-Windows-Windows Defender/Operational'):
        checks.append({'channel':name, 'alert_count':observed.get(name),
                       'status':'STALE_EVIDENCE' if not 0<=age<=30 else
                       'OBSERVED' if name in observed else 'TELEMETRY_NOT_OBSERVED'})
    return {'source_time':stamp.isoformat(),'age_hours':round(age,2), 'checks':checks,
            'environment_errors':env.get('errors',[]),
            'scope':'Alert buckets only, not effective agent collection configuration'}


def atomic(path, report):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.gap-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(report,f,indent=2,ensure_ascii=False)
            f.write('\n')
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--notify',action='store_true')
    args=ap.parse_args()
    os.umask(0o077)
    sys.path.insert(0,str(BASE))
    import audit_v04 as core
    now=dt.datetime.now(UTC)
    source=core.LATEST if core.LATEST.is_file() else core.SEED
    raw=source.read_bytes()
    official, collection=core.stix_db(raw)
    local=core.local_db()
    rules, errors=inventory(core)
    rows=classify(official,local,rules)
    if errors:
        for r in rows:
            if r['status'] in ('NO_RULE_MAPPING','NO_POSITIVE_LEVEL_MAPPING'):
                r['status']='INCOMPLETE_INVENTORY'
    counts=dict(collections.Counter(r['status'] for r in rows))
    local_counts=dict(collections.Counter(r['local_status'] for r in rows))
    folder=BASE/'reports'
    try:
        env=json.loads((folder/'environment-intelligence-latest.json').read_text())
        tele=telemetry(env,now)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        tele={'status':'CONTEXT_REQUIRED','error':type(exc).__name__}
    report={'version':'1.1','time':now.isoformat(),'reference_collection':collection,
            'reference_sha256':hashlib.sha256(raw).hexdigest(), 'rule_definitions':len(rules),
            'parse_errors':errors,'mapping_counts':counts,'local_counts':local_counts,
            'telemetry':tele,'techniques':rows,
            'scope':'Static file inventory, includes overrides and possibly unloaded rules; no proof of detection coverage; no production changes'}
    folder.mkdir(parents=True,exist_ok=True)
    atomic(folder/('gap-analysis-'+now.strftime('%Y%m%dT%H%M%S%fZ')+'.json'),report)
    atomic(folder/'gap-analysis-latest.json',report)
    summary={k:report[k] for k in ('rule_definitions','parse_errors','mapping_counts','local_counts','telemetry')}
    print(json.dumps(summary,indent=2,ensure_ascii=False))
    if args.notify:
        from notify import notify
        ok=notify('Gap Analysis',f'Mapping inventory: {counts}; local: {local_counts}; XML errors: {len(errors)}. No confirmed detection gaps.', 'WARNING' if errors else 'INFO')
        print('Telegram:', 'OK' if ok else 'FAILED')
    return 1 if errors else 0

if __name__=='__main__':
    raise SystemExit(main())
