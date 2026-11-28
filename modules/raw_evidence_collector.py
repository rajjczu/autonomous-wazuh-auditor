"""v2.4.5: bounded historical raw events. Never imports an AI/network module."""
import argparse
import collections
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import time
import uuid

from auditor_common import BASE, atomic, canonical, locked, now, read_json, safe_dir, sha

VERSION = '2.4.5'
MAX_BYTES = 4*1024*1024
MAX_RECORDS = 4000
MAX_REPOSITORY = 32*1024*1024
RETENTION = 7*86400
EVENT_IDS = ('1', '3', '5')

def timestamp_age(value, current):
    try:
        stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return None
        return round((current-stamp.timestamp())/86400, 3)
    except (ValueError, TypeError, AttributeError):
        return None

def bounded_sample(source, byte_limit=MAX_BYTES, record_limit=MAX_RECORDS, per_id=8):
    if not 1024 <= byte_limit <= MAX_BYTES or not 1 <= record_limit <= MAX_RECORDS or not 1 <= per_id <= 30:
        raise ValueError('INVALID_LIMIT')
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        offset = max(0, before.st_size-byte_limit)
        stream.seek(offset)
        raw = stream.read(byte_limit)
        after = os.fstat(stream.fileno())
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError('SOURCE_CHANGED')
    # An offset may land inside a record; drop that fragment, even if it looks valid.
    if offset:
        raw = raw.partition(b'\n')[2]
    lines = raw.splitlines()
    counts = collections.Counter()
    pools = {key: {} for key in EVENT_IDS}
    malformed = 0
    rejected = collections.Counter()
    processed = 0
    for line in lines[:record_limit]:
        processed += 1
        try:
            event = json.loads(line)
            system = event.get('data', {}).get('system', {})
            eid = str(system.get('eventID', ''))
            if eid not in EVENT_IDS or event.get('decoder', {}).get('name') != 'sysmon-linux':
                continue
            full = event.get('full_log')
            if not isinstance(full, str) or not full or '\n' in full or '\r' in full or '\x00' in full or len(full.encode()) > 65536:
                rejected['UNSUPPORTED_FULL_LOG_FOR_LINE_PROTOCOL'] += 1
                continue
            counts[eid] += 1
            payload = event.get('data', {}).get('eventdata', {})
            # Joint context only diversifies tests; it never proves benign behavior.
            context = [payload.get(k) for k in ('image', 'user', 'parentImage', 'DestinationIp', 'destinationPort', 'protocol')]
            diversity = sha(canonical(context))
            record = {'full_log': full, 'event_id': eid, 'timestamp': event.get('timestamp'),
                      'source_record_sha256': sha(line), 'full_log_sha256': sha(full.encode()),
                      'metadata': {'system': system, 'eventdata': payload, 'agent': event.get('agent'), 'location': event.get('location')}}
            record['metadata_sha256'] = sha(canonical(record['metadata']))
            # Keep distinct raw events inside a stratum; repeat GUIDs are not duplicates.
            pools[eid].setdefault(diversity, {})[record['full_log_sha256']] = record
        except (ValueError, TypeError, AttributeError):
            malformed += 1
    chosen = []
    for eid in EVENT_IDS:
        queues = [list(sorted(rows.values(), key=lambda r:r['full_log_sha256'])) for _,rows in sorted(pools[eid].items())]
        while len([r for r in chosen if r['event_id']==eid]) < per_id and any(queues):
            for queue in queues:
                if queue and len([r for r in chosen if r['event_id']==eid]) < per_id:
                    chosen.append(queue.pop(0))
    return chosen, {'source': str(source), 'source_size': before.st_size, 'source_mtime_ns': before.st_mtime_ns,
                    'source_mtime': dt.datetime.fromtimestamp(before.st_mtime,dt.timezone.utc).isoformat(),
                    'read_limit_bytes': byte_limit, 'bytes_read': min(before.st_size,byte_limit),
                    'record_limit': record_limit, 'records_examined': processed,
                    'record_limit_reached': len(lines)>record_limit, 'malformed_records': malformed, 'rejected_cases':dict(rejected),
                    'observed_event_counts': dict(counts), 'tail_sha256': sha(raw)}

def prune(repository, incoming, current, maximum=MAX_REPOSITORY, prefixes=('sample-',)):
    if incoming > maximum:
        raise ValueError('SAMPLE_TOO_LARGE')
    rows = []
    for p in repository.iterdir():
        if p.is_symlink() or not p.is_dir() or not p.name.startswith(prefixes):
            raise ValueError('UNMANAGED_REPOSITORY_ENTRY')
        # No recursion into links and no deletion outside the managed sample repository.
        entries = list(p.iterdir())
        if any(q.is_symlink() or not q.is_file() for q in entries):
            raise ValueError('UNSAFE_SAMPLE_ENTRY')
        rows.append((p.stat().st_mtime, p, sum(q.stat().st_size for q in entries)))
    size = sum(row[2] for row in rows)
    for stamp, p, count in sorted(rows):
        if current-stamp>RETENTION or size+incoming>maximum:
            for q in p.iterdir():
                q.unlink()
            p.rmdir()
            size -= count
    if size+incoming>maximum:
        raise ValueError('RETENTION_LIMIT')

def collect(base=BASE, source=Path('/var/ossec/logs/archives/archives.json'), per_id=8, **limits):
    repository = safe_dir(base/'data/private/evidence')
    with locked(base/'database/raw-evidence.lock'):
        cases, info = bounded_sample(source,per_id=per_id,**limits)
        current = time.time()
        job = 'sample-'+uuid.uuid4().hex
        manifest = {'version':VERSION,'id':job,'time':now(),'representative':False,'historical':True,
                    'source':info,'cases':[], 'privacy':'LOCAL_ONLY_NO_AI_NO_TELEGRAM_RAW'}
        blobs = {}
        for case in cases:
            case_id = 'case-'+case['event_id']+'-'+case['full_log_sha256'][:20]
            blob = canonical(case)+b'\n'
            blobs[case_id+'.json'] = blob
            manifest['cases'].append({'id':case_id,'event_id':case['event_id'],'sha256':sha(blob),
                                      'full_log_sha256':case['full_log_sha256'],'metadata_sha256':case['metadata_sha256'],
                                      'timestamp':case['timestamp'],'age_days':timestamp_age(case['timestamp'],current)})
        # One private cases file keeps fsync overhead bounded on I/O constrained hosts.
        packed=b''.join(blobs.values())
        manifest['storage']='jsonl-v1'
        manifest['cases_file_sha256']=sha(packed)
        manifest['manifest_sha256'] = sha(canonical(manifest))
        size = sum(len(v) for v in blobs.values())+len(canonical(manifest))+1024
        prune(repository,size,current)
        folder = safe_dir(repository/job)
        try:
            atomic(folder/'cases.jsonl',packed,raw=True)
            atomic(folder/'manifest.json',manifest)
        except BaseException:
            # Incomplete samples are ignored by consumers, retained for diagnosis.
            raise
        summary = {'version':VERSION,'time':now(),'sample_id':job,'status':'READY' if not info['malformed_records'] and all(any(c['event_id']==e for c in cases) for e in EVENT_IDS) else 'HOLD',
                   'case_count':len(cases),'selected_event_counts':dict(collections.Counter(c['event_id'] for c in cases)),
                   'source_mtime':info['source_mtime'],'source_age_days':round((current-info['source_mtime_ns']/1e9)/86400,3),
                   'bytes_read':info['bytes_read'],'records_examined':info['records_examined'],'malformed_records':info['malformed_records'],'rejected_cases':info['rejected_cases'],
                   'manifest_sha256':manifest['manifest_sha256'],'representative':False,'historical':True,'deployment_allowed':False,
                   'warning':'Historical bounded sample; no conclusion about current noise, FP rate or detection coverage.'}
        atomic(base/'reports/raw-evidence-latest.json',summary)
        return summary

def load_cases(base, sample_id):
    from auditor_common import ident
    ident(sample_id)
    folder = base/'data/private/evidence'/sample_id
    if folder.is_symlink():
        raise ValueError('UNSAFE_SAMPLE')
    manifest = read_json(folder/'manifest.json')
    digest = manifest.pop('manifest_sha256')
    if sha(canonical(manifest)) != digest or manifest['id'] != sample_id:
        raise ValueError('MANIFEST_INTEGRITY')
    out=[]
    packed={}
    if manifest.get('storage')=='jsonl-v1':
        path=folder/'cases.jsonl'
        if path.is_symlink() or path.stat().st_size>8*1024*1024:raise ValueError('CASE_INTEGRITY')
        payload=path.read_bytes()
        if sha(payload)!=manifest['cases_file_sha256']:raise ValueError('CASE_INTEGRITY')
        for line in payload.splitlines():
            case=json.loads(line)
            key='case-'+case['event_id']+'-'+case['full_log_sha256'][:20]
            if key in packed:raise ValueError('DUPLICATE_CASE')
            packed[key]=(case,line+b'\n')
        if len(packed)!=len(manifest['cases']):raise ValueError('CASE_COUNT_MISMATCH')
    for row in manifest['cases']:
        ident(row['id'])
        if packed:
            case,blob=packed[row['id']]
            if sha(blob)!=row['sha256']:raise ValueError('CASE_INTEGRITY')
        else:
            path=folder/(row['id']+'.json')
            if path.is_symlink() or sha(path.read_bytes()) != row['sha256']:
                raise ValueError('CASE_INTEGRITY')
            case=read_json(path,128*1024)
        if sha(case['full_log'].encode())!=row['full_log_sha256'] or sha(canonical(case['metadata']))!=row['metadata_sha256']:
            raise ValueError('PAYLOAD_INTEGRITY')
        out.append(case)
    if not out or len(out)>90:
        raise ValueError('MISSING_CASES')
    return out, digest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',type=Path,default=BASE)
    p.add_argument('--per-id',type=int,choices=range(1,31),default=8)
    args=p.parse_args()
    print(json.dumps(collect(args.base,per_id=args.per_id)))

if __name__=='__main__':
    main()
