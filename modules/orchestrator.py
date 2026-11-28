#!/usr/bin/env python3
"""Sequential, bounded local advisory workflow; no production changes."""
import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

BASE = Path('/opt/wazuh-auditor')
STEPS = [('decision_engine.py', [], 45), ('task_manager.py', ['sync'], 90), ('task_executor.py', [], 90), ('pipeline.py', ['cycle'], 1200)]

def atomic(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.orchestrator-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def run(base):
    folder = base / 'reports'
    with (folder / 'orchestrator.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({'status': 'BUSY'}))
            return 0
        report = {'version': '1.8', 'started': dt.datetime.now(dt.timezone.utc).isoformat(), 'steps': [], 'status': 'OK'}
        for name, args, timeout in STEPS:
            start = time.monotonic()
            step = {'module': name}
            try:
                p = subprocess.run([sys.executable, str(base/'modules'/name), '--base', str(base), *args], cwd=base, capture_output=True, text=True, timeout=timeout, check=False)
                step['returncode'] = p.returncode
                if p.returncode:
                    step['status'] = 'ERROR'
                    # Do not copy arbitrary stderr or private report data to journal.
                else:
                    obj = json.loads(p.stdout)
                    if name == 'decision_engine.py':
                        step['tasks'] = len(obj['tasks'])
                    elif name == 'task_manager.py':
                        step['imported'] = obj['imported']
                        step['tasks'] = len(obj['tasks'])
                    else:
                        step['results'] = obj['results']
                    step['status'] = 'OK'
            except subprocess.TimeoutExpired:
                step['status'] = 'TIMEOUT'
            except (OSError, ValueError, KeyError, TypeError) as e:
                step.update(status='ERROR', error_type=type(e).__name__)
            step['seconds'] = round(time.monotonic()-start, 2)
            report['steps'].append(step)
            if step['status'] != 'OK':
                report['status'] = 'ERROR'
                break
            if any(r.get('status') in ('ERROR','UNSUPPORTED') for r in step.get('results', [])):
                report['status'] = 'REVIEW'
        report['finished'] = dt.datetime.now(dt.timezone.utc).isoformat()
        atomic(folder/'orchestrator-latest.json', report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 1 if report['status'] == 'ERROR' else 0

if __name__ == '__main__':
    os.umask(0o077)
    p = argparse.ArgumentParser(); p.add_argument('--base', type=Path, default=BASE)
    sys.exit(run(p.parse_args().base.resolve()))
