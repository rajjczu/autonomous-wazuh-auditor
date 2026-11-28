#!/usr/bin/env python3
"""Local read-only inventory; no external API or production changes."""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET

BASE = Path('/opt/wazuh-auditor')
WAZUH = Path('/var/ossec')
UTC = dt.timezone.utc

def run(*args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=60, check=True)
    return p.stdout

def agents_from(text):
    result = []
    for line in text.splitlines():
        m = re.match(r'^\s*ID:\s*(\d+),\s*Name:\s*(.*?),\s*IP:\s*.*?,\s*(.*?)\s*$', line)
        if m:
            result.append(dict(id=m[1], name=m[2], status=m[3]))
    if not result:
        raise ValueError('No agent records parsed')
    return result

def groups_from(text):
    groups = []
    for line in text.splitlines():
        m = re.fullmatch(r'\s*(.*?)\s+\((\d+)\)\s*', line)
        if m:
            groups.append(dict(name=m[1], members=int(m[2])))
    m = re.search(r'Unassigned agents:\s*(\d+)', text)
    return dict(groups=groups, unassigned=int(m[1]) if m else None)

def config_summary(path):
    # Wazuh permits several top-level XML blocks. Do not store raw XML,
    # command text, passwords, integration keys or directory contents.
    raw = path.read_text(encoding='utf-8')
    raw = re.sub(r'<\?xml[^?]*\?>', '', raw)
    root = ET.fromstring('<wrapper>'+raw+'</wrapper>')
    blocks = []
    for block in root:
        logs = []
        for loc in block.findall('localfile'):
            fmt = loc.findtext('log_format', '')
            entry = {'format': fmt}
            if fmt == 'eventchannel':
                entry['channel'] = loc.findtext('location', '')
                entry['filtered'] = loc.find('query') is not None
            logs.append(entry)
        fim = []
        for sc in block.findall('syscheck'):
            fim.append({'disabled': sc.findtext('disabled'), 'directory_entries': len(sc.findall('directories')), 'registry_entries': len(sc.findall('windows_registry'))})
        blocks.append({'type': block.tag, 'selector_keys': sorted(block.attrib), 'localfiles': logs, 'fim': fim})
    return blocks

def atomic_json(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.environment-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, indent=2, ensure_ascii=False)
            f.write('\n')
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def build():
    now = dt.datetime.now(UTC)
    issues, errors = [], []
    report = {'version':'1.0', 'time':now.isoformat(), 'scope':'Local inventory and alert-derived evidence only; no effective remote configuration or detection coverage proof', 'issues':issues, 'errors':errors}
    def capture(key, fn):
        try:
            report[key] = fn()
        except Exception as e:
            errors.append({'component':key, 'error_type':type(e).__name__})
    capture('agents', lambda: agents_from(run(str(WAZUH/'bin/agent_control'), '-l')))
    capture('groups', lambda: groups_from(run(str(WAZUH/'bin/agent_groups'), '-l')))
    configs=[]
    for p in [WAZUH/'etc/ossec.conf', *sorted((WAZUH/'etc/shared').glob('*/agent.conf'))]:
        try:
            configs.append({'path':str(p), 'blocks':config_summary(p)})
        except Exception as e:
            errors.append({'component':str(p), 'error_type':type(e).__name__})
    report['configuration_inventory']=configs
    for a in report.get('agents', []):
        if a['status'] not in ('Active', 'Active/Local'):
            issues.append({'type':'AGENT_NOT_ACTIVE', 'agent':a['name'], 'status':a['status']})
    for g in report.get('groups',{}).get('groups',[]):
        if g['members']==0:
            issues.append({'type':'EMPTY_GROUP','group':g['name']})
    if report.get('groups',{}).get('unassigned'):
        issues.append({'type':'UNASSIGNED_AGENTS','count':report['groups']['unassigned']})
    reports = {}
    for name, max_age in [('alert-intelligence-24h.json',30),('noise-intelligence-24h.json',30),('v04-latest.json',30),('ai-reviews.json',24),('ai-independent-reviews.json',24),('upstream-sync.json',30)]:
        p = BASE/'reports'/name
        try:
            age=(now.timestamp()-p.stat().st_mtime)/3600
            reports[name]={'mtime_age_hours':round(age,2),'stale_by_mtime':age>max_age}
            if age>max_age:
                issues.append({'type':'REPORT_MTIME_OLD','report':name})
        except OSError:
            issues.append({'type':'REPORT_MISSING','report':name})
    report['report_freshness']=reports
    try:
        a=json.loads((BASE/'reports/alert-intelligence-24h.json').read_text())
        report['alert_evidence']={k:a[k] for k in ('time','hours','total','hosts','decoders','windows_channels') if k in a}
        observed={b['key'] for b in a.get('hosts',{}).get('buckets',[])}
        if 'agents' in report:
            registered={x['name'].removesuffix(' (server)') for x in report['agents']}
            report['alert_hosts_not_in_inventory']=sorted(observed-registered)
            report['registered_not_observed_in_alert_buckets']=sorted(registered-observed)
        channels={b['key'] for b in a.get('windows_channels',{}).get('buckets',[])}
        for channel in ('Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational'):
            if channel not in channels:
                issues.append({'type':'CHANNEL_NOT_OBSERVED_IN_ALERT_REPORT','channel':channel})
    except Exception as e:
        errors.append({'component':'alert_evidence','error_type':type(e).__name__})
    return report

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--notify',action='store_true')
    args=parser.parse_args()
    os.umask(0o077)
    r=build()
    folder=BASE/'reports'
    folder.mkdir(parents=True,exist_ok=True)
    stamp=dt.datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')
    atomic_json(folder/f'environment-intelligence-{stamp}.json',r)
    atomic_json(folder/'environment-intelligence-latest.json',r)
    summary={'agents':len(r.get('agents',[])), 'issues':r['issues'], 'errors':r['errors']}
    print(json.dumps(summary,indent=2,ensure_ascii=False))
    if args.notify:
        try:
            from notify import notify
            ok=notify('Environment Intelligence',f"Inventory: {summary['agents']} agents; {len(r['issues'])} observations; {len(r['errors'])} errors", 'WARNING' if r['issues'] or r['errors'] else 'INFO')
            print('Telegram:', 'OK' if ok else 'FAILED')
        except Exception as e:
            print('Telegram error:',type(e).__name__)
    return 1 if r['errors'] else 0

if __name__=='__main__':
    raise SystemExit(main())
