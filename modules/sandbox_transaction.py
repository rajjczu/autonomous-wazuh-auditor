"""Sandbox-only durable transaction and independent lease recovery. No shell input."""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

from auditor_common import atomic,canonical,configuration_fingerprint,digest,ident,locked,now,read_json,relative_xml,safe_dir,sha

ROOT=Path('/var/ossec')
HOME=Path('/opt/wazuh-lab/auditor-transactions')
DIRECTORIES=('ruleset','etc/rules','etc/decoders','etc/lists')
TERMINAL=('RESTORED','RECOVERY_FAILED')

def identity():
    if os.geteuid()!=0 or socket.gethostname()!='WazuhSandbox':raise ValueError('NOT_SANDBOX')
    addresses=subprocess.check_output(['ip','-o','-4','addr','show'],text=True,timeout=10)
    if not re.search(r'\binet 192\.0\.2\.44/',addresses):raise ValueError('WRONG_SANDBOX_IP')
    info=subprocess.check_output([str(ROOT/'bin/wazuh-control'),'info'],text=True,timeout=15)
    if 'WAZUH_TYPE="server"' not in info or 'WAZUH_VERSION="v4.14.11"' not in info:raise ValueError('WRONG_WAZUH_IDENTITY')
    return {'hostname':'WazuhSandbox','ip':'192.0.2.44','type':'server'}

def file_signature(path):
    if path.is_symlink():raise ValueError('SYMLINK_RULESET')
    st=path.stat()
    if not path.is_file() or st.st_size>8*1024*1024:raise ValueError('UNSAFE_RULESET_FILE')
    return {'sha256':sha(path.read_bytes()),'mode':st.st_mode&0o777,'uid':st.st_uid,'gid':st.st_gid}

def snapshot(root=None):
    root=ROOT if root is None else Path(root)
    out={}
    for directory in DIRECTORIES:
        folder=root/directory
        if folder.is_symlink() or not folder.is_dir():raise ValueError('UNSAFE_RULESET_DIRECTORY')
        for p in sorted(folder.rglob('*')):
            if p.is_symlink():raise ValueError('SYMLINK_RULESET')
            if p.is_file():out[str(p.relative_to(root))]=file_signature(p)
    out['etc/ossec.conf']=file_signature(root/'etc/ossec.conf')
    return out

def job_path(value):
    ident(value)
    return HOME/value

def state_load(job):
    state=read_json(job_path(job)/'state.json')
    if state['id']!=job:raise ValueError('TRANSACTION_ID_MISMATCH')
    return state

def state_save(state):
    atomic(job_path(state['id'])/'state.json',state)

def command(args,timeout=90):
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    diagnostic=p.stdout+'\n'+p.stderr
    if p.returncode or re.search(r'\b(?:WARNING|ERROR|CRITICAL|FATAL)(?:\s*\(\d+\))?:',diagnostic,re.I):
        raise RuntimeError('VALIDATION_OR_SERVICE_ERROR')
    return p

def health():
    command(['systemctl','is-active','--quiet','wazuh-manager'],15)
    for name in ('wazuh-analysisd','wazuh-db'):command(['pgrep','-x',name],15)
    return True

def active():
    rows=[]
    for p in HOME.glob('txn-*/state.json'):
        if p.is_symlink() or p.parent.is_symlink():raise ValueError('UNSAFE_JOURNAL')
        state=read_json(p)
        if state['phase'] not in ('RESTORED','COMMITTED'):rows.append(state)
    return rows

def begin(request):
    job=ident(request['id'])
    if active():raise ValueError('PENDING_RECOVERY')
    if not 1<=len(request['changes'])<=8:raise ValueError('INVALID_CHANGE_COUNT')
    before=snapshot()
    if sha(canonical(before))!=request['baseline_sha256']:raise ValueError('BASELINE_CHANGED')
    health()
    folder=job_path(job)
    if folder.exists():raise ValueError('TRANSACTION_REPLAY')
    safe_dir(folder)
    seen=set()
    state={'id':job,'phase':'PREPARING','created':now(),'deadline':time.time()+300,
           'baseline':before,'configuration_snapshot':configuration_fingerprint(ROOT),'changes':[],'candidate_sha256':digest(request['candidate_sha256'])}
    state_save(state)
    for change in request['changes']:
        rel=relative_xml(change['path'])
        if rel in seen or rel not in before or before[rel]['sha256']!=change['base_sha256']:raise ValueError('BASE_HASH_OR_PATH')
        seen.add(rel)
        row={'path':rel,'base_sha256':digest(change['base_sha256']),'new_sha256':digest(change['new_sha256'])}
        original=ROOT/rel
        destination=folder/'backup'/rel
        atomic(destination,original.read_bytes(),raw=True,mode=before[rel]['mode'])
        if sha(destination.read_bytes())!=row['base_sha256']:raise ValueError('BACKUP_INTEGRITY')
        state['changes'].append(row)
        state_save(state)
    state['phase']='PREPARED';state_save(state)
    return {'phase':state['phase'],'baseline_sha256':sha(canonical(before))}

def install(request):
    state=state_load(request['id'])
    if state['phase']!='PREPARED' or state['deadline']<time.time():raise ValueError('NOT_PREPARED')
    if snapshot()!=state['baseline']:raise ValueError('BASELINE_CHANGED')
    if state.get('configuration_snapshot') and configuration_fingerprint(ROOT)!=state['configuration_snapshot']:raise ValueError('SANDBOX_CONFIGURATION_CHANGED')
    supplied=request['files']
    if set(supplied)!={c['path'] for c in state['changes']}:raise ValueError('PAYLOAD_PATHS')
    payloads={}
    for row in state['changes']:
        raw=base64.b64decode(supplied[row['path']],validate=True)
        if len(raw)>2*1024*1024 or sha(raw)!=row['new_sha256']:raise ValueError('PAYLOAD_HASH')
        payloads[row['path']]=raw
    # Durable phase BEFORE first mutation. Watchdog can restore after any kill.
    state['phase']='APPLYING';state['deadline']=time.time()+300;state_save(state)
    try:
        for row in state['changes']:
            rel=row['path'];signature=state['baseline'][rel]
            atomic(ROOT/rel,payloads[rel],raw=True,mode=signature['mode'])
            os.chown(ROOT/rel,signature['uid'],signature['gid'])
        command([str(ROOT/'bin/wazuh-analysisd'),'-t'],120)
        state['phase']='INSTALLED';state_save(state)
        return {'phase':'INSTALLED','configuration_valid':True}
    except BaseException:
        # Lease remains active even if this process dies before restore completes.
        restore(state['id'])
        raise

def sync_stage(value):
    stage=Path(value)
    if not re.fullmatch(r'/opt/wazuh-lab/snapshots/[a-f0-9]{32}',str(stage)) or stage.is_symlink():raise ValueError('UNSAFE_SYNC_STAGE')
    return stage

def begin_sync(request):
    job=ident(request['id'])
    if active():raise ValueError('PENDING_RECOVERY')
    stage=sync_stage(request['stage'])
    staged=snapshot(stage)
    if (stage/'ruleset.xml').is_symlink():raise ValueError('UNSAFE_RULESET_SECTION')
    if sha(canonical(staged))!=request['stage_sha256']:raise ValueError('SYNC_STAGE_CHANGED')
    before=snapshot();health()
    folder=job_path(job)
    if folder.exists():raise ValueError('TRANSACTION_REPLAY')
    safe_dir(folder)
    state={'id':job,'kind':'sync','phase':'PREPARING','baseline':before,'stage':str(stage),
           'configuration_snapshot':configuration_fingerprint(ROOT),
           'stage_sha256':request['stage_sha256'],'ruleset_sha256':sha((stage/'ruleset.xml').read_bytes()),'created':now(),'deadline':time.time()+600,'changes':[]}
    state_save(state)
    backup=folder/'backup';safe_dir(backup)
    for directory in DIRECTORIES:
        destination=backup/directory;destination.mkdir(parents=True,exist_ok=True,mode=0o700)
        command(['rsync','-a','--safe-links',str(ROOT/directory)+'/',str(destination)+'/'],180)
    config=ROOT/'etc/ossec.conf';st=config.stat()
    atomic(backup/'etc/ossec.conf',config.read_bytes(),raw=True,mode=st.st_mode&0o777,owner=(st.st_uid,st.st_gid))
    # Flush the independent backup before allowing any service or ruleset mutation.
    for path in backup.rglob('*'):
        if path.is_file():
            with path.open('rb') as stream:os.fsync(stream.fileno())
    if snapshot(backup)!=before:raise ValueError('SYNC_BACKUP_INTEGRITY')
    state['phase']='PREPARED';state_save(state)
    return {'phase':state['phase']}

def apply_sync(request):
    import xml.etree.ElementTree as ET
    state=state_load(ident(request['id']))
    if state.get('kind')!='sync' or state['phase']!='PREPARED':raise ValueError('SYNC_NOT_PREPARED')
    stage=Path(state['stage'])
    if snapshot()!=state['baseline'] or sha(canonical(snapshot(stage)))!=state['stage_sha256'] or sha((stage/'ruleset.xml').read_bytes())!=state['ruleset_sha256']:raise ValueError('SYNC_BASE_OR_STAGE_CHANGED')
    if configuration_fingerprint(ROOT)!=state['configuration_snapshot']:raise ValueError('SANDBOX_CONFIGURATION_CHANGED')
    section=ET.parse(stage/'ruleset.xml').getroot()
    if section.tag!='ruleset':raise ValueError('INVALID_RULESET_SECTION')
    config=ROOT/'etc/ossec.conf'
    wrapper=ET.fromstring('<wrapper>'+config.read_text()+'</wrapper>')
    configs=wrapper.findall('ossec_config')
    if not configs:raise ValueError('INVALID_SANDBOX_CONFIGURATION')
    for cfg in configs:
        for old in cfg.findall('ruleset'):cfg.remove(old)
    configs[0].append(section)
    new_config=('\n\n'.join(ET.tostring(c,encoding='unicode') for c in configs)+'\n').encode()
    state['phase']='APPLYING';state['manager_reloaded']=True;state['deadline']=time.time()+600;state_save(state)
    try:
        command(['systemctl','stop','wazuh-manager'],90)
        for directory in DIRECTORIES:
            command(['rsync','-a','--delete','--safe-links',str(stage/directory)+'/',str(ROOT/directory)+'/'],180)
        st=state['baseline']['etc/ossec.conf']
        atomic(config,new_config,raw=True,mode=st['mode'],owner=(st['uid'],st['gid']))
        command([str(ROOT/'bin/wazuh-analysisd'),'-t'],120)
        command(['systemctl','start','wazuh-manager'],360);health()
        state['phase']='SYNCED_UNCOMMITTED';state['installed_snapshot']=snapshot();state['installed_configuration_snapshot']=configuration_fingerprint(ROOT);state['deadline']=time.time()+300;state_save(state)
        return {'phase':state['phase'],'commit_required':True}
    except BaseException:
        restore(state['id'],actor='sync_failure');raise

def restore(job,actor='explicit_controller'):
    state=state_load(job)
    if state['phase']=='RESTORED':
        return {'phase':'RESTORED','verified':snapshot()==state['baseline']}
    state['phase']='RESTORING';state['deadline']=time.time()+300;state_save(state)
    try:
        if state.get('kind')=='sync':
            backup=job_path(job)/'backup'
            # A kill while PREPARING cannot have changed the sandbox. Verify rather than
            # trying to restore from a potentially incomplete backup.
            if snapshot()!=state['baseline']:
                if snapshot(backup)!=state['baseline']:raise ValueError('SYNC_BACKUP_INTEGRITY')
                command(['systemctl','stop','wazuh-manager'],90)
                for directory in DIRECTORIES:
                    command(['rsync','-a','--delete','--safe-links',str(backup/directory)+'/',str(ROOT/directory)+'/'],180)
                st=state['baseline']['etc/ossec.conf']
                atomic(ROOT/'etc/ossec.conf',(backup/'etc/ossec.conf').read_bytes(),raw=True,mode=st['mode'],owner=(st['uid'],st['gid']))
        else:
            for row in state['changes']:
                rel=relative_xml(row['path']);backup=job_path(job)/'backup'/rel
                raw=backup.read_bytes()
                if backup.is_symlink() or sha(raw)!=row['base_sha256']:raise ValueError('BACKUP_INTEGRITY')
                st=state['baseline'][rel]
                atomic(ROOT/rel,raw,raw=True,mode=st['mode']);os.chown(ROOT/rel,st['uid'],st['gid'])
        command([str(ROOT/'bin/wazuh-analysisd'),'-t'],120)
        # logtest loads files independently; no service restart is required for file candidates.
        # Verify the manager remains alive and no unrelated config changed.
        if state.get('manager_reloaded'):
            command(['systemctl','restart','wazuh-manager'],360)
        try:
            health()
        except RuntimeError:
            command(['systemctl','start','wazuh-manager'],360)
            health()
        if snapshot()!=state['baseline']:raise ValueError('ROLLBACK_SIGNATURE_MISMATCH')
        if state.get('configuration_snapshot') and configuration_fingerprint(ROOT)!=state['configuration_snapshot']:raise ValueError('ROLLBACK_CONFIGURATION_MISMATCH')
        state['phase']='RESTORED';state['restored']=now();state['restore_actor']=actor;state_save(state)
        return {'phase':'RESTORED','verified':True,'baseline_sha256':sha(canonical(state['baseline']))}
    except BaseException:
        state['phase']='RECOVERY_FAILED';state['deadline']=time.time()+60;state_save(state)
        raise

def dispatch(request):
    identity()
    safe_dir(HOME)
    with locked(HOME/'transaction.lock'):
        op=request.get('op')
        if op=='identity':return identity()
        if op=='snapshot':return {'files':snapshot(),'active':[{'id':r['id'],'phase':r['phase'],'deadline':r['deadline']} for r in active()]}
        if op=='status':
            state=state_load(ident(request['id']))
            return {k:v for k,v in state.items() if k in ('id','phase','created','deadline','restored','restore_actor','candidate_sha256')}
        if op=='begin':return begin(request)
        if op=='begin_sync':return begin_sync(request)
        if op=='apply_sync':return apply_sync(request)
        if op=='commit_sync':
            state=state_load(ident(request['id']))
            if state.get('kind')!='sync' or state['phase']!='SYNCED_UNCOMMITTED':raise ValueError('SYNC_NOT_COMMITTABLE')
            if snapshot()!=state['installed_snapshot']:raise ValueError('SYNC_CHANGED_BEFORE_COMMIT')
            if configuration_fingerprint(ROOT)!=state['installed_configuration_snapshot']:raise ValueError('CONFIGURATION_CHANGED_BEFORE_COMMIT')
            health();state['phase']='COMMITTED';state['committed']=now();state_save(state)
            return {'phase':'COMMITTED'}
        if op=='install':return install(request)
        if op=='activate':
            state=state_load(ident(request['id']))
            if state['phase']!='INSTALLED':raise ValueError('NOT_INSTALLED')
            state['manager_reloaded']=True;state['deadline']=time.time()+600;state_save(state)
            command(['systemctl','restart','wazuh-manager'],360)
            health()
            state['deadline']=time.time()+300;state_save(state)
            return {'phase':'INSTALLED','sandbox_manager_restarted':True}
        if op=='restore':return restore(ident(request['id']))
        if op=='heartbeat':
            state=state_load(ident(request['id']))
            if state['phase'] not in ('PREPARED','INSTALLED'):raise ValueError('NOT_ACTIVE')
            state['deadline']=time.time()+300;state_save(state);return {'phase':state['phase']}
        if op=='recover':
            results=[]
            for state in active():
                # Force recovery is allowed only from the production lab lock holder.
                if request.get('force') is True or state['deadline']<=time.time():results.append({'id':state['id'],**restore(state['id'],actor='explicit_recovery' if request.get('force') is True else 'lease_watchdog')})
            return {'recovered':results,'pending':len(active())}
        raise ValueError('UNKNOWN_OPERATION')

def main():
    os.umask(0o077)
    try:
        if sys.argv[1:]==['--recover-expired']:
            request={'op':'recover'}
        elif sys.argv[1:]:raise ValueError('UNSUPPORTED_ARGUMENTS')
        else:
            raw=sys.stdin.buffer.read(24*1024*1024+1)
            if len(raw)>24*1024*1024:raise ValueError('REQUEST_TOO_LARGE')
            request=json.loads(raw)
        print(json.dumps(dispatch(request)))
    except Exception as e:
        # No source XML or raw event content in output.
        print(json.dumps({'error':type(e).__name__,'code':str(e) if type(e) in (ValueError,RuntimeError) else 'OPERATION_FAILED'}))
        return 1
    return 0

if __name__=='__main__':sys.exit(main())
