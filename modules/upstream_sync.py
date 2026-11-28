#!/usr/bin/env python3
"""Update public research repositories; never deploy rules."""
import argparse, datetime, fcntl, json, os, sqlite3, subprocess, sys, tempfile
from pathlib import Path
BASE=Path(os.environ.get('WAZUH_AUDITOR_BASE','/opt/wazuh-auditor'))
REPOS={'sigma':'https://github.com/SigmaHQ/sigma.git','socfortress':'https://github.com/socfortress/Wazuh-Rules.git'}

def git(root,*args):
    return subprocess.check_output(['git','-c','gc.auto=0','-c','maintenance.auto=false','-C',str(root),*args],text=True,timeout=300).strip()

def sync_repo(name,url):
    root=BASE/'data/upstream'/name
    if not root.exists():
        subprocess.run(['git','-c','gc.auto=0','clone','--depth','1',url,str(root)],check=True,timeout=300)
    if git(root,'remote','get-url','origin').removesuffix('.git').rstrip('/').lower()!=url.removesuffix('.git').lower():
        raise ValueError('Unexpected origin')
    if git(root,'status','--porcelain'):
        raise ValueError('Working tree not clean')
    old=git(root,'rev-parse','HEAD')
    # Fetch only from known HTTPS origin; preserve prior objects, never reset local changes.
    git(root,'fetch','--no-tags','--no-recurse-submodules','origin')
    git(root,'merge','--ff-only','@{upstream}')
    return {'old':old,'new':git(root,'rev-parse','HEAD')}

def indexed_revisions():
    p=BASE/'database/knowledge.db'
    if not p.exists(): return {}
    try:
        with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=10) as db:
            return dict(db.execute('SELECT repo,commit_id FROM docs GROUP BY repo,commit_id'))
    except sqlite3.Error: return {}

def write_report(report):
    dest=BASE/'reports/upstream-sync.json'; dest.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=dest.parent,prefix='.upstream-')
    try:
        with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
        os.replace(tmp,dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def run(notify=False):
    (BASE/'database').mkdir(parents=True,exist_ok=True)
    with (BASE/'database/upstream-sync.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print('Upstream sync already running'); return 75
        report={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'repos':{},'index':'UNCHANGED','scope':'Public research only; no production changes'}
        for name,url in REPOS.items():
            try: report['repos'][name]=sync_repo(name,url)
            except (OSError,ValueError,subprocess.SubprocessError) as e:
                report['repos'][name]={'error':type(e).__name__}
        errors=any('error' in x for x in report['repos'].values())
        if errors: report['index']='PRESERVED_ON_SYNC_ERROR'
        elif indexed_revisions()!= {n:x['new'] for n,x in report['repos'].items()}:
            try:
                subprocess.run([sys.executable,str(BASE/'modules/knowledge_base.py'),'index'],check=True,timeout=1800)
                report['index']='REBUILT'
            except (OSError,subprocess.SubprocessError) as e:
                report['index']='INDEX_FAILED'; report['error']=type(e).__name__; errors=True
        write_report(report); print(json.dumps(report,indent=2))
        if notify and (errors or report['index']=='REBUILT'):
            try:
                subprocess.run([sys.executable,str(BASE/'modules/notify.py'),'UPSTREAM','WARNING' if errors else 'INFO', 'Synchronizacja publicznych regul: '+report['index']],check=True,timeout=30)
            except (OSError,subprocess.SubprocessError): print('Notification failed',file=sys.stderr)
        return int(errors)

if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--notify',action='store_true'); a=p.parse_args(); sys.exit(run(a.notify))
