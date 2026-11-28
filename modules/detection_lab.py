#!/usr/bin/env python3
"""Read-only baseline and pfSense correlation tests. No candidate installation."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

BASE = Path('/opt/wazuh-auditor')
BIN = '/var/ossec/bin/wazuh-logtest'
CASES = [
    ('ssh-invalid-user', 'Oct 15 21:07:00 lab sshd[29205]: Invalid user labtest from 192.0.2.10 port 48928', '5710', 5, 'sshd'),
    ('ssh-accepted', 'Oct 15 21:07:00 lab sshd[29205]: Accepted publickey for labtest from 192.0.2.10 port 48928 ssh2', '5715', 3, 'sshd'),
]

def run_case(case, runner=subprocess.run):
    name, event, rule, level, decoder = case
    expected = f'{rule}:{level}:{decoder}'
    try:
        p = runner([BIN, '-U', expected], input=event+'\n', text=True,
                   capture_output=True, timeout=60, check=False)
        output = p.stdout + '\n' + p.stderr
        errors = bool(re.search(r'\b(?:ERROR|CRITICAL|FATAL)\b', output))
        status = 'PASS' if p.returncode == 0 and not errors else 'REVIEW'
        return dict(name=name, expected=expected, status=status,
                    returncode=p.returncode, diagnostic=output[-5000:])
    except (OSError, subprocess.TimeoutExpired) as e:
        return dict(name=name, expected=expected, status='ERROR', diagnostic=type(e).__name__)

def save(report, directory):
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=directory, delete=False) as f:
        json.dump(report, f, indent=2)
        tmp = Path(f.name)
    os.replace(tmp, directory/'detection-lab-latest.json')

def pf_event(src, dst, port):
    return (f'Nov 26 11:50:46 pfSense filterlog[88404]: '
            f'67,,,1770004521,igb0,match,block,in,4,0x0,,242,37239,0,none,6,tcp,40,'
            f'{src},{dst},50201,{port},0,S,3507151291,,1024,,')


def correlation_cases():
    src, dst = '192.0.2.10', '198.51.100.10'
    return [
        ('pf-vertical', [pf_event(src,dst,8000+i) for i in range(10)], '110500'),
        ('pf-horizontal', [pf_event(src,f'198.51.100.{10+i}',8000) for i in range(10)], '110501'),
        ('pf-same-port', [pf_event(src,dst,8000) for i in range(10)], None),
        ('pf-distinct-sources', [pf_event(f'192.0.2.{10+i}',dst,8000+i) for i in range(10)], None),
        ('pf-below-threshold', [pf_event(src,dst,8000+i) for i in range(9)], None),
    ]


def parse_sequence(output, events):
    output = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", output)
    blocks = re.split(r"(?m)^\s*\*\*Phase 1: Completed pre-decoding\.\s*$", output)[1:]
    ids, valid = [], len(blocks) == len(events)
    for i, block in enumerate(blocks):
        event = re.search(r"(?m)^\s*full event: '(.*)'\s*$", block)
        parts = re.split(r"(?m)^\s*\*\*Phase 3: Completed filtering \(rules\)\.\s*$", block)
        decoder = re.search(r"(?m)^\s*name: 'pf'\s*$", parts[0])
        rule = re.search(r"(?m)^\s*id: '([0-9]+)'\s*$", parts[1]) if len(parts)==2 else None
        ids.append(rule.group(1) if rule else None)
        valid = valid and bool(event and i < len(events) and event.group(1)==events[i] and decoder and rule)
    return ids, valid


def run_sequence(case, runner=subprocess.run):
    name, events, target = case
    try:
        p = runner([BIN], input='\n'.join(events)+'\n', text=True,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90, check=False)
        output = p.stdout or ''
        ids, valid = parse_sequence(output, events)
        scans = [(i+1, rid) for i,rid in enumerate(ids) if rid in ('110500','110501')]
        expected = [(10,target)] if target else []
        complete = (p.returncode == 0 and valid
                    and not re.search(r'\b(?:ERROR|CRITICAL|FATAL)\b',output))
        passed = complete and scans == expected and all(rid=='87701' for i,rid in enumerate(ids) if (i+1,rid) not in expected)
        return dict(name=name, status='PASS' if passed else 'REVIEW',
                    expected=expected, observed=scans, rule_ids=ids,
                    event_count=len(events), returncode=p.returncode,
                    parsed_complete=valid,
                    warnings=[line.strip() for line in output.splitlines() if 'WARNING:' in line],
                    diagnostic=output[-20000:] if not passed else '')
    except (OSError, subprocess.TimeoutExpired) as e:
        return dict(name=name,status='ERROR',diagnostic=type(e).__name__)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    results = [run_case(c) for c in CASES] + [run_sequence(c) for c in correlation_cases()]
    report = dict(version='1.3.1-correlation', time=dt.datetime.now(dt.timezone.utc).isoformat(),
                  scope='Existing rules only; synthetic single events and isolated pfSense sequences; no deployment approval', results=results)
    save(report, BASE/'reports')
    print(json.dumps([{k:v for k,v in r.items() if k != 'diagnostic'} for r in results], indent=2))
    return 0 if all(r['status']=='PASS' for r in results) else 1

if __name__ == '__main__':
    raise SystemExit(main())
