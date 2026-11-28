#!/usr/bin/env python3
"""Read-only Wazuh rules inventory, local and official MITRE comparison."""
import argparse
import collections
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

BASE = Path('/opt/wazuh-auditor')
WAZUH = Path('/var/ossec')
REPORTS = BASE / 'reports'
DATA = BASE / 'data' / 'mitre'
LATEST = DATA / 'enterprise-attack.json'
SEED = BASE / 'data' / 'enterprise-attack-20.1.json'
META = DATA / 'download.json'
URL = ('https://raw.githubusercontent.com/mitre-attack/attack-stix-data/'
       'master/enterprise-attack/enterprise-attack.json')
IDFMT = re.compile(r'T\d{4}(?:\.\d{3})?\Z')
MAX_BYTES = 128 * 1024 * 1024


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def atomic(path, raw):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.v04-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def save_json(path, obj):
    atomic(path, (json.dumps(obj, ensure_ascii=False, indent=2) + '\n').encode())


def local_db():
    p = WAZUH / 'var/db/mitre.db'
    with sqlite3.connect(p.as_uri() + '?mode=ro', uri=True) as db:
        rows = db.execute('''SELECT t.id,r.external_id,t.name,t.deprecated,t.revoked_by
            FROM technique t JOIN reference r ON t.id=r.id
            WHERE r.source='mitre-attack' AND r.type='technique' ''').fetchall()
    internal = {r[0]: r[1] for r in rows}
    result = {r[1]: {'name':r[2], 'revoked':bool(r[4]), 'deprecated':bool(r[3]),
                    'replacements':[internal[r[4]]] if r[4] in internal else []} for r in rows}
    if 'T1059' not in result or len(result) < 500:
        raise ValueError('Local MITRE database failed sanity check')
    return result


def stix_db(raw, minimum=500):
    bundle = json.loads(raw)
    if bundle.get('type') != 'bundle' or not isinstance(bundle.get('objects'), list):
        raise ValueError('Not a STIX bundle')
    objects = {}
    for obj in bundle['objects']:
        oid = obj.get('id')
        if not oid:
            continue
        if oid not in objects or obj.get('modified','') > objects[oid].get('modified',''):
            objects[oid] = obj
    result, internal = {}, {}
    for obj in objects.values():
        if obj.get('type') != 'attack-pattern':
            continue
        for ref in obj.get('external_references', []):
            tid = ref.get('external_id','')
            if ref.get('source_name') == 'mitre-attack' and IDFMT.fullmatch(tid):
                if tid in result and internal.get(obj['id']) != tid:
                    raise ValueError('Duplicate STIX technique identifier')
                internal[obj['id']] = tid
                result[tid] = {'name':obj['name'], 'revoked':bool(obj.get('revoked')),
                               'deprecated':bool(obj.get('x_mitre_deprecated')), 'replacements':[]}
    for obj in objects.values():
        if (obj.get('type') == 'relationship' and obj.get('relationship_type') == 'revoked-by'
                and not obj.get('revoked') and not obj.get('x_mitre_deprecated')):
            a, b = internal.get(obj.get('source_ref')), internal.get(obj.get('target_ref'))
            if a and b and b not in result[a]['replacements']:
                result[a]['replacements'].append(b)
    if len(result) < minimum or 'T1059' not in result:
        raise ValueError('STIX catalog failed sanity check')
    collections_info = [{'name':o.get('name'), 'version':o.get('x_mitre_version')}
                        for o in objects.values() if o.get('type') == 'x-mitre-collection']
    return result, collections_info


def refresh():
    old = LATEST if LATEST.is_file() else SEED
    old_raw = old.read_bytes() if old.is_file() else None
    old_count = len(stix_db(old_raw)[0]) if old_raw else 500
    headers = {'User-Agent':'Wazuh-Auditor/0.4', 'Accept':'application/json'}
    if LATEST.is_file() and META.is_file():
        try:
            meta = json.loads(META.read_text())
            if meta.get('sha256') == sha(old_raw) and meta.get('etag'):
                headers['If-None-Match'] = meta['etag']
        except (ValueError, OSError):
            pass
    req = urllib.request.Request(URL, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read(MAX_BYTES + 1)
            etag = resp.headers.get('ETag')
        if len(raw) > MAX_BYTES:
            raise ValueError('STIX download exceeds size limit')
        # Reject suspiciously truncated catalogs, not every legitimate deletion.
        new, _ = stix_db(raw, max(500, int(old_count * 0.95)))
        if raw != old_raw or not LATEST.is_file():
            atomic(LATEST, raw)
        save_json(META, {'etag':etag, 'sha256':sha(raw), 'checked_at':now(), 'count':len(new)})
        return 'UPDATED' if raw != old_raw else 'UNCHANGED'
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and LATEST.is_file():
            return 'UNCHANGED'
        return f'FAILED_HTTP_{exc.code}'
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 'FAILED_' + type(exc).__name__


def status(tid, catalog):
    if re.fullmatch(r'\$\([\w.]+\)', tid):
        return 'DYNAMIC'
    if not IDFMT.fullmatch(tid):
        return 'INVALID_FORMAT'
    obj = catalog.get(tid)
    if obj is None:
        return 'UNKNOWN'
    if obj['revoked']:
        return 'REVOKED'
    if obj['deprecated']:
        return 'DEPRECATED'
    return 'VALID'


def fragment(path):
    from modules.wazuh_xml import fragment as parse_fragment
    return parse_fragment(path)


def split(value):
    return [v for v in re.split(r'[\s,]+', value or '') if v]


def scan(local, official):
    counts, local_counts, official_counts, matrix = (collections.Counter() for _ in range(4))
    findings, rules, groups = [], [], set()
    locations = collections.defaultdict(list)
    def issue(kind, **kwargs):
        findings.append(dict(kind=kind, **kwargs))
    for dirname in ('ruleset/rules', 'etc/rules'):
        for path in sorted((WAZUH / dirname).glob('*.xml')):
            if path.is_symlink() or not path.is_file():
                continue
            counts['files_seen'] += 1
            try:
                root = fragment(path)
            except (ET.ParseError, ValueError, OSError) as exc:
                issue('XML_PARSE_REVIEW', file=str(path), error=str(exc)[:300])
                counts['files_unparsed'] += 1
                continue
            counts['files_parsed'] += 1
            for group in root.iter('group'):
                groups.update(split(group.get('name') or group.text))
            for rule in root.iter('rule'):
                counts['rules'] += 1
                rid = rule.get('id', '')
                item = {'rule_id':rid, 'file':str(path), 'origin':dirname,
                        'overwrite':rule.get('overwrite') == 'yes'}
                rules.append((item, rule))
                locations[rid].append(item)
                if not rid.isdigit():
                    issue('RULE_ID_REVIEW', **item)
                for node in rule.findall('./mitre/id'):
                    tid = (node.text or '').strip()
                    ls, ss = status(tid, local), status(tid, official)
                    local_counts[ls] += 1
                    official_counts[ss] += 1
                    matrix[f'{ls}/{ss}'] += 1
                    if ls == ss and ls in ('VALID','DYNAMIC'):
                        continue
                    kind = ('DB_OUTDATED' if ls == 'UNKNOWN' and ss == 'VALID'
                            else 'MITRE_REVIEW')
                    issue(kind, **item, mitre_id=tid, local_status=ls, official_status=ss,
                          official_name=official.get(tid, {}).get('name'),
                          official_replacements=[{'id':t, 'local_status':status(t,local),
                                                   'official_status':status(t,official)}
                                                  for t in official.get(tid,{}).get('replacements',[])])
    for rid, items in locations.items():
        if len(items) > 1:
            explicit = (len(items) == 2 and sum(x['overwrite'] for x in items) == 1
                        and {x['origin'] for x in items} == {'etc/rules','ruleset/rules'}
                        and any(x['overwrite'] and x['origin']=='etc/rules' for x in items))
            issue('EXPLICIT_OVERRIDE' if explicit else 'DUPLICATE_ID_REVIEW',
                  rule_id=rid, definitions=items)
    configured_lists = set()
    config_parsed = False
    try:
        config = fragment(WAZUH / 'etc/ossec.conf')
        for node in config.findall('.//ruleset/list'):
            if node.text:
                configured_lists.add(node.text.strip())
        config_parsed = True
    except (ET.ParseError, ValueError, OSError) as exc:
        issue('CONFIG_PARSE_REVIEW', error=str(exc)[:300])
    # Dependency checks are inventory heuristics, not the manager's active rule tree.
    for item, rule in rules:
        for tag in ('if_sid','if_matched_sid'):
            for node in rule.findall(tag):
                for target in split(node.text):
                    if target.isdigit() and target not in locations:
                        issue('SID_NOT_IN_INVENTORY', **item, field=tag, target=target)
        for tag in ('if_group','if_matched_group'):
            for node in rule.findall(tag):
                for target in split(node.text):
                    if re.fullmatch(r'[\w.-]+',target) and target not in groups:
                        issue('GROUP_NOT_IN_INVENTORY', **item, field=tag, target=target)
        for node in rule.findall('list'):
            name = (node.text or '').strip()
            if not name or '$(' in name:
                continue
            p = Path(name)
            if not p.is_absolute():
                p = WAZUH / p
            if not p.is_file():
                issue('CDB_SOURCE_NOT_FOUND', **item, target=name,
                      compiled_exists=Path(str(p)+'.cdb').is_file())
            if config_parsed and name not in configured_lists:
                issue('CDB_DECLARATION_REVIEW', **item, target=name)
    return {'counts':dict(counts), 'local':dict(local_counts), 'official':dict(official_counts),
            'matrix':dict(matrix), 'findings':findings,
            'findings_count':dict(collections.Counter(f['kind'] for f in findings))}


def send(message, severity='INFO'):
    sys.path.insert(0, str(BASE / 'modules'))
    from notify import notify
    return notify('AUDITOR v0.4', message, severity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', action='store_true', help='Refresh official reference catalog')
    parser.add_argument('--notify', action='store_true', help='Send summary to existing Telegram channel')
    args = parser.parse_args()
    os.umask(0o077)
    REPORTS.mkdir(parents=True, exist_ok=True)
    DATA.mkdir(parents=True, exist_ok=True)
    with (REPORTS / '.v04.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refresh_state = refresh() if args.refresh else 'NOT_REQUESTED'
        source = LATEST if LATEST.is_file() else SEED
        raw = source.read_bytes()
        official, version = stix_db(raw)
        local = local_db()
        report = scan(local, official)
        report.update({'version':'0.4.1-core', 'time':now(), 'reference':str(source),
                       'reference_sha256':sha(raw), 'reference_collection':version,
                       'refresh':refresh_state, 'catalog_counts':{'local':len(local),'official':len(official)},
                       'scope':'File inventory; not active manager rule tree. Findings require review.'})
        stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
        path = REPORTS / f'v04-audit-{stamp}.json'
        save_json(path, report)
        save_json(REPORTS / 'v04-latest.json', {k:v for k,v in report.items() if k!='findings'} | {'report':str(path)})
        summary = {k:report[k] for k in ('counts','local','official','matrix','findings_count','refresh','reference_collection')}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        print('Report:', path)
        if args.notify:
            msg = (f"Pliki: {report['counts'].get('files_parsed',0)}/{report['counts'].get('files_seen',0)}\n"
                   f"Reguly: {report['counts'].get('rules',0)}\n"
                   f"MITRE lokalnie: {report['local']}\nMITRE oficjalnie: {report['official']}\n"
                   f"Problemy do weryfikacji: {report['findings_count']}\n"
                   f"Aktualizacja STIX: {refresh_state}\nRaport: {path.name}\n"
                   'Tryb tylko do odczytu. Nie zmieniono regul.')
            warn = refresh_state.startswith('FAILED') or report['counts'].get('files_unparsed',0)
            if not send(msg, 'WARNING' if warn else 'INFO'):
                return 1
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print('Auditor failed:', type(exc).__name__, str(exc)[:300], file=sys.stderr)
        if '--notify' in sys.argv:
            try:
                send('Audyt techniczny nie zakonczyl sie: '+type(exc).__name__, 'ERROR')
            except Exception:
                pass
        sys.exit(1)
