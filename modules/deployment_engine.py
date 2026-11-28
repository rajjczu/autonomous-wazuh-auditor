"""Explicit-release production deployment; sandbox rehearsal uses the same candidate."""
import argparse
import base64
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
import uuid

import approval_engine
from auditor_common import BASE,atomic,canonical,configuration_fingerprint,ident,locked,manifest_hash,now,read_json,safe_dir,sha
from candidate_test_engine import load_candidate,run as sandbox_test,verify_production
from effectiveness_monitor import resources

RELEASE=Path('/etc/wazuh-auditor/production-release.json')
WAZUH=Path('/var/ossec')

def validate_release(release,cid,mh,current=None):
    current=current or time.time()
    if release.get('candidate_id')!=cid or release.get('manifest_sha256')!=mh:raise ValueError('RELEASE_VERSION_MISMATCH')
    for key in ('allow_first_production_deployment','allow_manager_restart','allow_rollback'):
        if release.get(key) is not True:raise ValueError('SEPARATE_PRODUCTION_AUTHORIZATION_REQUIRED')
    start=dt.datetime.fromisoformat(release['window_start']).timestamp()
    end=dt.datetime.fromisoformat(release['window_end']).timestamp()
    if not start<=current<end or not 0<end-start<=1800:raise ValueError('OUTSIDE_DEPLOYMENT_WINDOW')
    return True

def validate_config(root=WAZUH):
    p=subprocess.run([str(root/'bin/wazuh-analysisd'),'-t'],text=True,capture_output=True,timeout=180)
    import re
    diagnostics=[{'severity':m.group(1).upper(),'code':m.group(2)} for m in re.finditer(r'\b(WARNING|ERROR|CRITICAL|FATAL)(?:\s*\((\d+)\))?:',p.stdout+p.stderr,re.I)]
    if p.returncode or diagnostics:
        error=RuntimeError('CONFIGURATION_INVALID_OR_WARNING')
        error.validation={'returncode':p.returncode,'diagnostics':diagnostics[:30]}
        raise error

def manager_health():
    for name in ('wazuh-manager','wazuh-indexer','wazuh-dashboard','filebeat'):
        subprocess.run(['systemctl','is-active','--quiet',name],check=True,timeout=15,capture_output=True)

def restart_manager():
    # This callable is reachable only after all release and consumed approval gates.
    subprocess.run(['systemctl','restart','wazuh-manager'],check=True,capture_output=True,timeout=360)

def production_health():
    manager_health()
    from deployment_checks import run
    return {'services':'ACTIVE','detections':run()}


def apply_files(manifest,files,journal,backup,root=WAZUH,validate=validate_config,restart=restart_manager,health=production_health,context=None):
    """No AI input. Persist APPLYING before writes; rollback includes a reload."""
    state={'phase':'PREPARING','time':now(),'candidate_id':manifest['id'],'manifest_sha256':manifest_hash(manifest),'files':[]}
    if context:state['production_request_id']=ident(context['production_request_id'])
    safe_dir(backup)
    for row in manifest['changes']:
        path=root/row['path']
        if path.is_symlink() or sha(path.read_bytes())!=row['base_sha256']:raise ValueError('BASE_CHANGED')
        st=path.stat();raw=base64.b64decode(files[row['path']],validate=True)
        if sha(raw)!=row['new_sha256']:raise ValueError('PAYLOAD_CHANGED')
        target=backup/row['path'];atomic(target,path.read_bytes(),raw=True,mode=st.st_mode&0o777)
        state['files'].append({'path':row['path'],'base_sha256':row['base_sha256'],'new_sha256':row['new_sha256'],'mode':st.st_mode&0o777,'uid':st.st_uid,'gid':st.st_gid})
    atomic(journal,state)
    try:
        state['phase']='APPLYING';atomic(journal,state)
        for row in state['files']:
            path=root/row['path']
            if sha(path.read_bytes())!=row['base_sha256']:raise ValueError('CONCURRENT_CHANGE')
            atomic(path,base64.b64decode(files[row['path']]),raw=True,mode=row['mode']);os.chown(path,row['uid'],row['gid'])
        validate(root);state['phase']='RESTARTING';atomic(journal,state)
        restart();checked=health()
        if isinstance(checked,dict):state['post_deployment_checks']=checked
        for row in state['files']:
            if sha((root/row['path']).read_bytes())!=row['new_sha256']:raise RuntimeError('POST_DEPLOYMENT_HASH')
        state['phase']='DEPLOYED';state['finished']=now();atomic(journal,state)
        return state
    except BaseException:
        state['phase']='ROLLING_BACK';atomic(journal,state)
        try:
            for row in state['files']:
                path=root/row['path'];raw=(backup/row['path']).read_bytes()
                if sha(raw)!=row['base_sha256']:raise ValueError('BACKUP_INTEGRITY')
                atomic(path,raw,raw=True,mode=row['mode']);os.chown(path,row['uid'],row['gid'])
            validate(root);restart();checked=health()
            if isinstance(checked,dict):state['rollback_checks']=checked
            if any(sha((root/r['path']).read_bytes())!=r['base_sha256'] for r in state['files']):raise RuntimeError('ROLLBACK_HASH')
            state['phase']='ROLLED_BACK';atomic(journal,state)
        except BaseException:
            state['phase']='ROLLBACK_FAILED';atomic(journal,state)
            raise
        raise

def plan(cid,base=BASE):
    folder,manifest,_=load_candidate(base,cid)
    return {'id':cid,'manifest_sha256':manifest_hash(manifest),'status':'RELEASE_AUTHORIZATION_REQUIRED',
            'requirements':['Valid version-bound approval','Separately authorized production-release.json','30-minute maximum window','Unchanged production fingerprint','Resources within thresholds','Backup and verified rollback'],
            'production_enabled':False}

def deploy(cid,base=BASE,release_path=None):
    folder,manifest,files=load_candidate(base,cid);mh=manifest_hash(manifest)
    release_file=Path(release_path) if release_path is not None else RELEASE
    if release_file!=RELEASE and (release_file.parent!=Path('/run/wazuh-auditor/releases') or not release_file.name.startswith('production-') or release_file.suffix!='.json'):raise ValueError('UNTRUSTED_RELEASE_LOCATION')
    # Missing release blocks before config validation, backup, approval consumption or writes.
    if not release_file.is_file() or release_file.is_symlink():raise ValueError('FIRST_PRODUCTION_DEPLOYMENT_NOT_AUTHORIZED')
    if release_file.stat().st_uid!=0 or release_file.stat().st_mode&0o077:raise ValueError('INSECURE_RELEASE_FILE')
    if release_file!=RELEASE and (release_file.parent.is_symlink() or release_file.parent.stat().st_uid!=0 or release_file.parent.stat().st_mode&0o077):raise ValueError('INSECURE_RELEASE_DIRECTORY')
    release=read_json(release_file,16384);validate_release(release,cid,mh)
    request_id=release.get('production_request_id')
    if release_file!=RELEASE and not request_id:raise ValueError('PRODUCTION_REQUEST_REQUIRED')
    if request_id:
        import production_workflow
        production_workflow.validate_binding(release,base)
    if socket.gethostname()!='wazuh':raise ValueError('NOT_PRODUCTION_HOST')
    ip=subprocess.check_output(['ip','-o','-4','addr','show'],text=True,timeout=10)
    if '192.0.2.15/' not in ip:raise ValueError('PRODUCTION_IP_MISMATCH')
    with locked(base/'database/deployment.lock'),locked(base/'database/lab-controller.lock'):
        # Never deploy while an earlier interrupted operation is unresolved.
        for p in (base/'database/deployments').glob('*.json'):
            if read_json(p)['phase'] not in ('DEPLOYED','ROLLED_BACK'):raise ValueError('MANUAL_RECOVERY_REQUIRED')
        _,_,report=approval_engine.checked_candidate(base,cid)
        if configuration_fingerprint()!=report['production_configuration_sha256']:raise ValueError('CONFIGURATION_CHANGED_SINCE_TEST')
        verify_production(manifest['production_fingerprint']);production_health();validate_config()
        atomic(base/'reports/production-workflow-preflight-latest.json',{'time':now(),'readiness':'READY','mitre_blocker':False,'configuration':'PASS','services':'ACTIVE'})
        sample=resources(delay=1)
        if sample['iowait_percent']>30 or sample['memory_available_percent']<10:raise ValueError('RESOURCES_OUTSIDE_WINDOW_POLICY')
        import effectiveness_monitor
        before=effectiveness_monitor.capture(base,live=True)
        ident(cid)
        if request_id:
            import production_workflow
            production_workflow.validate_binding(release,base)
        approval=approval_engine.consume(cid,mh,sha(canonical(report)),base,nonce=release.get('proposal_nonce'),production_request_id=request_id)
        job='deploy-'+uuid.uuid4().hex
        journal=base/'database/deployments'/(job+'.json');backup=base/'backups'/job
        result=apply_files(manifest,files,journal,backup,context={'production_request_id':request_id} if request_id else None)
        result['approval']=approval;result['baseline_monitor']=before;result['deployment_id']=job
        atomic(folder/'state.json',{'id':cid,'manifest_sha256':mh,'status':'DEPLOYED','time':now(),'deployment_id':job,'deployment_allowed':False})
        atomic(base/'reports/deployment-latest.json',result)
        return result

def rehearse(cid,base=BASE):
    result=sandbox_test(cid,base,activate=True)
    report={'version':'2.5.0','time':now(),'id':cid,'status':'REHEARSAL_PASS' if result['status']=='TESTED_PENDING_HUMAN_REVIEW' and result['steps'].get('activation',{}).get('sandbox_manager_restarted') else 'HOLD',
            'rollback_verified':result['rollback_verified'],'manifest_sha256':result['manifest_sha256'],'scope':'Sandbox apply, config validation, controlled manager restart, regression and rollback/restart. No production deployment.'}
    atomic(base/'reports/deployment-rehearsal-latest.json',report)
    return report

def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['plan','sandbox-rehearsal','deploy']);p.add_argument('id');a=p.parse_args()
    print(json.dumps({'plan':plan,'sandbox-rehearsal':rehearse,'deploy':deploy}[a.mode](a.id)))

if __name__=='__main__':main()
