#!/usr/bin/env python3
"""Wazuh MITRE maintenance: conservative, reviewable metadata-only changes."""
import argparse, collections, datetime, difflib, hashlib, json, os, re, shutil, sqlite3, subprocess, sys, tempfile, fcntl
from pathlib import Path
ROOT=Path('/var/ossec/etc/rules')
VENDOR=Path('/var/ossec/ruleset/rules')
DB=Path('/var/ossec/var/db/mitre.db')
OUT=Path('/opt/wazuh-auditor/reports')
VALIDATOR=Path('/var/ossec/bin/wazuh-analysisd')
TOKEN=re.compile(r'<!--.*?-->|<!\[CDATA\[.*?\]\]>|<rule\b[^>]*>.*?</rule\s*>',re.S)
PART=re.compile(r'<!--.*?-->|<!\[CDATA\[.*?\]\]>|<mitre\s*>.*?</mitre\s*>',re.S)
ID=re.compile(r'<!--.*?-->|<!\[CDATA\[.*?\]\]>|<id>(\s*)([^<]+?)(\s*)</id>',re.S)
IDFMT=re.compile(r'T\d{4}(?:\.\d{3})?\Z')

def digest(b): return hashlib.sha256(b).hexdigest()
def stamp(): return datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
def load_db():
    with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True) as c:
        rows=c.execute("SELECT t.id,r.external_id,t.name,t.deprecated,t.revoked_by FROM technique t JOIN reference r ON t.id=r.id WHERE r.source='mitre-attack' AND r.type='technique'").fetchall()
    internal={r[0]:r[1] for r in rows}
    data={r[1]:{'name':r[2],'deprecated':bool(r[3]),'revoked':r[4],'replacement':internal.get(r[4])} for r in rows}
    if 'T1059' not in data: raise RuntimeError('MITRE database sanity check failed')
    return data

def classify(i,db):
    if re.fullmatch(r'\$\([\w.]+\)',i): return 'DYNAMIC'
    if not IDFMT.fullmatch(i): return 'INVALID_FORMAT'
    if i not in db: return 'UNKNOWN'
    if db[i]['revoked']: return 'REVOKED'
    if db[i]['deprecated']: return 'DEPRECATED'
    return 'VALID'

def inspect(text,db,local):
    issues=[]; counts=collections.Counter(); changes=[]
    def rule(m):
        s=m.group();
        if not s.startswith('<rule'): return s
        counts['rules']+=1
        opening=s.split('>',1)[0]; match=re.search(r'\bid\s*=\s*[\"\'](\d+)[\"\']',opening)
        rid=match.group(1) if match else None
        def part(p):
            v=p.group()
            if not v.startswith('<mitre'): return v
            ids=[]
            for a in ID.finditer(v):
                if a.group(2) is not None: ids.append(a.group(2).strip())
            def replace(a):
                if a.group(2) is None: return a.group()
                i=a.group(2).strip(); status=classify(i,db); counts[status]+=1
                if status=='VALID': return a.group()
                target=db.get(i,{}).get('replacement')
                eligible=bool(local and rid and status=='REVOKED' and target and classify(target,db)=='VALID' and target not in ids)
                info={'rule_id':rid,'id':i,'status':status,'replacement':target,'eligible':eligible,'line':text.count('\n',0,m.start())+1}
                issues.append(info)
                if not eligible: return a.group()
                ids.append(target); changes.append(info)
                return '<id>'+a.group(1)+target+a.group(3)+'</id>'
            return ID.sub(replace,v)
        return PART.sub(part,s)
    result=TOKEN.sub(rule,text)
    return result,issues,counts,changes

def scan():
    db=load_db(); issues=[]; counts=collections.Counter(); files=[]
    for base in (ROOT,VENDOR):
        for p in sorted(base.glob('*.xml')):
            if p.is_symlink() or not p.is_file(): continue
            raw=p.read_bytes(); text=raw.decode('utf-8'); counts['files']+=1
            new,problems,c,changes=inspect(text,db,base==ROOT); counts.update(c)
            issues.extend(dict(x,file=str(p)) for x in problems)
            if changes: files.append({'file':str(p),'before_sha256':digest(raw),'after_sha256':digest(new.encode()),'changes':changes,'diff':''.join(difflib.unified_diff(text.splitlines(True),new.splitlines(True),fromfile=str(p),tofile=str(p)+' (proposed)'))})
    return {'version':'0.3','counts':dict(counts),'issues':issues,'files':files,'proposed_changes':sum(len(f['changes']) for f in files)}

def save(report,kind):
    OUT.mkdir(mode=0o700,parents=True,exist_ok=True); p=OUT/(kind+'-'+stamp()+'.json'); p.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n'); os.chmod(p,0o600)
    t=p.with_suffix('.txt'); t.write_text('\n'.join([json.dumps(report['counts'],indent=2),f"Proposed changes: {report['proposed_changes']}",*[f"{x['status']} {x['id']} rule={x['rule_id']} {x['file']} -> {x['replacement']}" for x in report['issues']],*[f['diff'] for f in report['files']]])); os.chmod(t,0o600)
    print(json.dumps(report['counts'],indent=2)); print('Proposed changes:',report['proposed_changes']); print('JSON:',p); print('TXT:',t); return p

def validate():
    r=subprocess.run([str(VALIDATOR),'-t'],timeout=300,capture_output=True,text=True); print(r.stdout+r.stderr); return r.returncode==0 and not re.search(r'\b(?:ERROR|CRITICAL|WARNING):',r.stdout+r.stderr)

def atomic(p,data,reference):
    fd,name=tempfile.mkstemp(prefix='.auditor-',dir=p.parent); os.close(fd); tmp=Path(name)
    try:
        tmp.write_bytes(data); shutil.copystat(reference,tmp); st=reference.stat(); os.chown(tmp,st.st_uid,st.st_gid); os.replace(tmp,p)
    finally: tmp.unlink(missing_ok=True)

def checked_path(s):
    p=Path(s)
    if p.parent!=ROOT or p.suffix!='.xml' or p.is_symlink() or not p.is_file(): raise RuntimeError('Unsafe path: '+s)
    return p

def apply(plan):
    approved=json.loads(Path(plan).read_text()); fresh=scan()
    if approved.get('version')!='0.3' or approved.get('files')!=fresh['files']: raise RuntimeError('Plan differs from current files or database; generate a new plan')
    if not fresh['files']: print('No changes'); return
    if not validate(): raise RuntimeError('Baseline validation failed or produced warnings; investigate first')
    db=load_db(); backup=OUT/('backup-'+stamp()); backup.mkdir(mode=0o700); manifest=[]; staged=[]
    for f in fresh['files']:
        p=checked_path(f['file']); raw=p.read_bytes(); new,_,_,_=inspect(raw.decode(),db,True); b=new.encode()
        if digest(raw)!=f['before_sha256'] or digest(b)!=f['after_sha256']: raise RuntimeError('File changed: '+str(p))
        copy=backup/p.name; shutil.copy2(p,copy); st=p.stat(); os.chown(copy,st.st_uid,st.st_gid); manifest.append({'file':str(p),'before':digest(raw),'after':digest(b)}); staged.append((p,b,copy))
    (backup/'manifest.json').write_text(json.dumps(manifest,indent=2)); changed=[]
    try:
        for p,b,copy in staged:
            if digest(p.read_bytes())!=digest(copy.read_bytes()): raise RuntimeError('Concurrent file modification: '+str(p))
            atomic(p,b,copy); changed.append((p,copy))
        if not validate(): raise RuntimeError('Post-change validation failed or produced warnings')
    except BaseException:
        for p,copy in reversed(changed): atomic(p,copy.read_bytes(),copy)
        print('Rollback completed:',backup,file=sys.stderr); raise
    print('Applied. Backup:',backup); print('No services restarted.'); save(scan(),'post-apply')

def rollback(directory):
    b=Path(directory).resolve()
    if b.parent!=OUT.resolve() or not b.name.startswith('backup-'): raise RuntimeError('Invalid backup directory')
    m=json.loads((b/'manifest.json').read_text()); staged=[]
    for f in m:
        p=checked_path(f['file']); copy=b/p.name
        if digest(p.read_bytes())!=f['after'] or digest(copy.read_bytes())!=f['before']: raise RuntimeError('File or backup changed: '+str(p))
        staged.append((p,copy))
    for p,copy in staged: atomic(p,copy.read_bytes(),copy)
    print('Restored files; validation:',validate()); print('No services restarted.')

def main():
    a=argparse.ArgumentParser(); g=a.add_mutually_exclusive_group(); g.add_argument('--audit',action='store_true'); g.add_argument('--plan',action='store_true'); g.add_argument('--dry-run',action='store_true'); g.add_argument('--apply',metavar='PLAN_JSON'); g.add_argument('--rollback',metavar='BACKUP_DIR'); args=a.parse_args()
    if os.geteuid()!=0: raise RuntimeError('Run with sudo')
    OUT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (OUT/'.auditor.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.apply: apply(args.apply)
        elif args.rollback: rollback(args.rollback)
        else:
            r=scan(); save(r,'plan' if args.plan or args.dry_run else 'audit');
            if args.dry_run:
                for f in r['files']: print(f['diff'])
if __name__=='__main__':
    try: main()
    except Exception as e: print('ERROR:',e,file=sys.stderr); sys.exit(2)
