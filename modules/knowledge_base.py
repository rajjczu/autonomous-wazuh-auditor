#!/usr/bin/env python3
"""Local public-source index and deterministic MITRE review validation."""
import argparse, hashlib, json, os, re, sqlite3, subprocess, tempfile
from pathlib import Path

BASE = Path(os.environ.get('WAZUH_AUDITOR_BASE', '/opt/wazuh-auditor'))
LOCAL = Path(os.environ.get('WAZUH_MITRE_DB', '/var/ossec/var/db/mitre.db'))
REPOS = {'socfortress': ('https://github.com/socfortress/Wazuh-Rules', {'.xml'}), 'sigma': ('https://github.com/SigmaHQ/sigma', {'.yml','.yaml'})}

def git(root, *args):
    return subprocess.check_output(['git','-C',str(root),*args],timeout=120).decode().strip()

def index():
    dest=BASE/'database/knowledge.db'; dest.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=dest.parent,prefix='knowledge-',suffix='.db'); os.close(fd)
    counts={}
    try:
        with sqlite3.connect(tmp) as db:
            db.execute('CREATE VIRTUAL TABLE docs USING fts5(repo UNINDEXED, path, commit_id UNINDEXED, sha256 UNINDEXED, content)')
            for name,(url,extensions) in REPOS.items():
                root=BASE/'data/upstream'/name
                rev=git(root,'rev-parse','HEAD')
                if git(root,'remote','get-url','origin').rstrip('/').removesuffix('.git').lower()!=url.lower(): raise ValueError('Unexpected repository origin: '+name)
                if git(root,'status','--porcelain','--untracked-files=no'): raise ValueError('Modified tracked files: '+name)
                count=0
                for rel in git(root,'ls-files','-z').split('\0'):
                    p=root/rel
                    if not rel or p.suffix.lower() not in extensions or p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()): continue
                    if p.stat().st_size>2_000_000: continue
                    raw=p.read_bytes()
                    db.execute('INSERT INTO docs VALUES (?,?,?,?,?)',(name,rel,rev,hashlib.sha256(raw).hexdigest(),raw.decode('utf-8',errors='replace'))); count+=1
                counts[name]=count
            db.commit()
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise RuntimeError('Integrity error')
        os.replace(tmp,dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print(json.dumps({'indexed':counts,'database':str(dest)},indent=2))

def search(query):
    tokens=re.findall(r'[\w]+',query)[:12]
    if not tokens: raise ValueError('Empty search')
    expr=' AND '.join('"'+t+'"' for t in tokens)
    with sqlite3.connect((BASE/'database/knowledge.db').as_uri()+'?mode=ro',uri=True) as db:
        rows=db.execute('SELECT repo,path,commit_id,sha256,snippet(docs,4,"[","]"," ... ",35) FROM docs WHERE docs MATCH ? ORDER BY rank LIMIT 10',(expr,)).fetchall()
    print(json.dumps([dict(repo=r[0],path=r[1],url=REPOS[r[0]][0]+'/blob/'+r[2]+'/'+r[1],sha256=r[3],snippet=r[4]) for r in rows],ensure_ascii=False,indent=2))

def validate():
    raw=(BASE/'data/mitre/enterprise-attack.json').read_bytes(); digest=hashlib.sha256(raw).hexdigest(); official={}
    for obj in json.loads(raw)['objects']:
        if obj.get('type')=='attack-pattern':
            for ref in obj.get('external_references',[]):
                if ref.get('source_name')=='mitre-attack' and ref.get('external_id'): official[ref['external_id']]=obj
    with sqlite3.connect(LOCAL.as_uri()+'?mode=ro',uri=True) as db:
        local={r[0]:r[1] for r in db.execute("SELECT r.external_id, CASE WHEN t.revoked_by IS NOT NULL AND t.revoked_by != '' THEN 'REVOKED' WHEN t.deprecated=1 THEN 'DEPRECATED' ELSE 'VALID' END FROM reference r JOIN technique t ON r.id=t.id WHERE r.source='mitre-attack' AND r.type='technique'")}
    out=[]
    for row in json.loads((BASE/'reports/ai-reviews.json').read_text())['reviews']:
        if not row.get('active'): continue
        checks=[]
        for tid in row['review'].get('mitre_recommendations',[]):
            obj=official.get(tid); status='UNKNOWN' if not obj else 'REVOKED' if obj.get('revoked') else 'DEPRECATED' if obj.get('x_mitre_deprecated') else 'VALID'
            checks.append(dict(id=tid,name=obj.get('name') if obj else None,official=status,local=local.get(tid,'MISSING')))
        stale=row.get('reference_sha256')!=digest
        decision='HOLD' if stale or not checks or any(c['official']!='VALID' or c['local']!='VALID' for c in checks) else 'SEMANTIC_REVIEW_REQUIRED'
        out.append(dict(rule_id=row['rule_id'],task_id=row['task_id'],checks=checks,reference_stale=stale,decision=decision))
    result={'reference_sha256':digest,'reviews':out,'scope':'Identifier validation only; no deployment'}
    dest=BASE/'reports/mitre-validation.json'; fd,tmp=tempfile.mkstemp(dir=dest.parent,prefix='mitre-');
    with os.fdopen(fd,'w') as f: json.dump(result,f,indent=2)
    os.replace(tmp,dest)
    print(json.dumps({'reviews':len(out),'held':sum(x['decision']=='HOLD' for x in out),'report':str(dest)},indent=2))

if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(); s=p.add_subparsers(dest='cmd',required=True); s.add_parser('index'); q=s.add_parser('search'); q.add_argument('query'); s.add_parser('validate'); a=p.parse_args()
    if a.cmd=='index': index()
    elif a.cmd=='search': search(a.query)
    else: validate()
