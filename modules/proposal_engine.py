#!/usr/bin/env python3
"""Read-only production inventory; generate advisory MITRE-only XML fragments."""
import argparse, collections, difflib, hashlib, json, os, sqlite3, sys, tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
BASE=Path('/opt/wazuh-auditor')
RULES=Path('/var/ossec/ruleset/rules')
LOCAL=Path('/var/ossec/var/db/mitre.db')

def sha(b): return hashlib.sha256(b).hexdigest()
def ro(p): return sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=30)
def atomic(path,obj):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.proposal-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(obj,f,ensure_ascii=False,indent=2)
        os.replace(tmp,path)
    finally: Path(tmp).unlink(missing_ok=True)

def propose(row, official, local, digest, verify):
    payload=json.loads(row['payload']); primary=json.loads(row['review']); independent=json.loads(row['independent']) if row['independent'] else None
    reasons=[]; checks=[]; xml=payload['public_xml']; replacement=None; diff=None
    if row['ref_sha']!=digest: reasons.append('STALE_REFERENCE')
    if not verify(row,xml): reasons.append('SOURCE_CHANGED_OR_UNVERIFIED')
    if not independent: reasons.append('NO_INDEPENDENT_REVIEW')
    elif independent.get('verdict')!='AGREE': reasons.append('REVIEW_NOT_AGREE')
    if row['reviewer']==row['model']: reasons.append('SAME_MODEL')
    if primary.get('requires_context') is not False: reasons.append('CONTEXT_REQUIRED')
    ids=primary.get('mitre_recommendations',[])
    if not isinstance(ids,list) or len(ids)!=1 or not isinstance(ids[0],str): reasons.append('AMBIGUOUS_RECOMMENDATION'); ids=[]
    for tid in ids:
        checks.append({'id':tid,'official':official.get(tid,'UNKNOWN'),'local':local.get(tid,'MISSING')})
        if official.get(tid)!='VALID' or local.get(tid)!='VALID': reasons.append('MITRE_NOT_COMPATIBLE')
    node=ET.fromstring(xml); tags=node.findall('mitre/id')
    if len(tags)!=1 or len(ids)!=1: reasons.append('NOT_SINGLE_MAPPING')
    else:
        old=tags[0].text
        candidates=[x['id'] for f in payload.get('mitre_findings',[]) if f.get('id')==old for x in f.get('successors',[])]
        if ids[0] not in candidates or official.get(old)!='REVOKED': reasons.append('NOT_OFFICIAL_SUCCESSOR')
        if independent and independent.get('mitre','').strip()!=ids[0]: reasons.append('REVIEW_MITRE_NOT_EXACT')
    if not reasons:
        tags[0].text=ids[0]; replacement=ET.tostring(node,encoding='unicode')
        diff=''.join(difflib.unified_diff(xml.splitlines(True),replacement.splitlines(True),fromfile='original-fragment',tofile='candidate-fragment'))
    return {'rule_id':row['rule_id'],'task_id':row['id'],'status':'HOLD' if reasons else 'CANDIDATE_NOT_TESTED','reasons':sorted(set(reasons)),'checks':checks,'original_xml':xml,'candidate_xml':replacement,'diff':diff,'primary':primary,'independent':independent,'source_sha256':row['source_sha'],'reference_sha256':row['ref_sha'],'scope':'Advisory only; XML fragment is not an installable rule file; tests and human approval required.'}

def main():
    sys.path.insert(0,str(BASE)); import ai_worker as w
    raw=(BASE/'data/mitre/enterprise-attack.json').read_bytes(); digest=sha(raw); official={}
    for o in json.loads(raw)['objects']:
        if o.get('type')=='attack-pattern':
            for r in o.get('external_references',[]):
                if r.get('source_name')=='mitre-attack' and r.get('external_id'): official[r['external_id']]='REVOKED' if o.get('revoked') else 'DEPRECATED' if o.get('x_mitre_deprecated') else 'VALID'
    with ro(LOCAL) as db:
        local=dict(db.execute("SELECT r.external_id, CASE WHEN t.revoked_by IS NOT NULL AND t.revoked_by!='' THEN 'REVOKED' WHEN t.deprecated=1 THEN 'DEPRECATED' ELSE 'VALID' END FROM reference r JOIN technique t ON t.id=r.id WHERE r.source='mitre-attack' AND r.type='technique'"))
    cache={}
    for p in (BASE/'data/upstream'/('wazuh-'+w.TAG)).glob('*.xml'):
        if not p.is_symlink() and p.is_file() and p.stat().st_size<=w.MAX_FILE:
            b=p.read_bytes(); cache[sha(b)]=(p,b)
    def verify(row,xml):
        item=cache.get(row['source_sha']);
        if not item: return False
        p,b=item; live=RULES/p.name
        try: return not live.is_symlink() and live.is_file() and live.stat().st_size<=w.MAX_FILE and live.read_bytes()==b and w.parse_public(b).get(row['rule_id'])==[xml]
        except (OSError,ValueError,ET.ParseError): return False
    with ro(BASE/'database/ai.db') as db:
        db.row_factory=sqlite3.Row; db.execute('BEGIN')
        rows=db.execute('SELECT t.*,r.model,r.review,i.model AS reviewer,i.review AS independent FROM tasks t JOIN results r ON r.task_id=t.id LEFT JOIN independent_reviews i ON i.task_id=t.id WHERE t.active=1 AND t.status=\'done\'').fetchall()
    out=[propose(r,official,local,digest,verify) for r in rows]
    dest=BASE/'proposals'/'mitre-proposals-v07.json'; dest.parent.mkdir(exist_ok=True)
    counts=dict(collections.Counter(x['status'] for x in out)); atomic(dest,{'counts':counts,'proposals':out}); print(json.dumps({'counts':counts,'report':str(dest)},indent=2))
if __name__=='__main__':
    os.umask(0o077); main()
