"""Transactional candidate tests, private results and mandatory verified rollback."""
import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

from auditor_common import BASE,atomic,canonical,configuration_fingerprint,ident,locked,manifest_hash,now,read_json,relative_xml,safe_dir,sha
import detection_lab
import lab_controller
import lab_integrity
import lab_regression
from logtest_parser import differences,parse
from raw_evidence_collector import load_cases

HELPER='/opt/wazuh-lab/bin/sandbox_transaction.py'

def test_bundle():
    names=('candidate_test_engine.py','logtest_parser.py','auditor_common.py','wazuh_xml.py','raw_evidence_collector.py',
           'detection_lab.py','lab_regression.py','lab_controller.py','lab_integrity.py','lab_sync.py','adaptive_xml.py')
    return {name:sha((Path(__file__).parent/name).read_bytes()) for name in names}

def rpc(request,timeout=300):
    for attempt in range(5):
        p=subprocess.run(lab_integrity.SSH+['python3 '+HELPER],input=json.dumps(request),text=True,capture_output=True,timeout=timeout)
        try:result=json.loads(p.stdout)
        except ValueError:raise RuntimeError('SANDBOX_INVALID_RESPONSE') from None
        if result.get('error')=='BlockingIOError' and attempt<4:
            # The remote lock rejected the request before dispatch; no operation was started.
            time.sleep(0.25*(attempt+1));continue
        if p.returncode or 'error' in result:raise RuntimeError('SANDBOX_'+str(result.get('error',''))+'_'+str(result.get('code','OPERATION_FAILED')))
        return result

def regression():
    results=[]
    for case in detection_lab.CASES:
        results.append(lab_regression.normalize(detection_lab.run_case(case,runner=lab_regression.sandbox_runner)))
    for case in detection_lab.correlation_cases():
        results.append(lab_regression.normalize(detection_lab.run_sequence(case,runner=lab_regression.sandbox_runner)))
    if len(results)!=7 or any(r['status']!='PASS' or r.get('warnings') for r in results):
        raise RuntimeError('REGRESSION_NOT_COMPLETE_OR_WARNING')
    return {'total':7,'passed':7,'warnings':0,'names':[r['name'] for r in results]}

def execute_events(events,identities=None,no_full_log_rule_ids=(),diagnostic=None):
    if not 1<=len(events)<=100 or any(not isinstance(e,str) or '\n' in e or '\r' in e or '\x00' in e or not e for e in events):raise ValueError('INVALID_TEST_EVENTS')
    started=time.monotonic()
    p=lab_regression.sandbox_runner([detection_lab.BIN],input='\n'.join(events)+'\n',text=True,
                                    stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=False)
    if p.returncode:raise RuntimeError('LOGTEST_EXIT_NONZERO')
    try:result=parse(p.stdout,events,identities=identities,no_full_log_rule_ids=no_full_log_rule_ids)
    except ValueError:
        if diagnostic:atomic(diagnostic,p.stdout.encode(),raw=True)
        raise
    return result,round(time.monotonic()-started,3)

def record_identity(case):
    system=case['metadata'].get('system') or {}
    result={('system.'+key):str(system[key]) for key in ('eventID','eventRecordID','systemTime') if system.get(key) not in (None,'','-')}
    if len(result)!=3:raise ValueError('SOURCE_RECORD_IDENTITY_REQUIRED')
    return result

def no_full_log_rules(replacements=None):
    from wazuh_xml import fragment,parse_text,loaded_paths
    root=Path('/var/ossec');options={};replacements=replacements or {}
    for path in loaded_paths(root,'rule'):
        rel=str(path.relative_to(root))
        tree=parse_text(base64.b64decode(replacements[rel]).decode()) if rel in replacements else fragment(path)
        for node in tree.iter('rule'):
            tokens={token for n in node.findall('options') for token in re.split(r'[,\s]+',n.text or '')}
            options.setdefault(node.get('id'),set()).add('no_full_log' in tokens)
    return {rid for rid,states in options.items() if states=={True}}

def additional_cases(cases):
    # Deterministic behavioral variations in log strings. Nothing is executed.
    output=[]
    for eid in ('1','3','5'):
        case=next((c for c in cases if c['event_id']==eid),None)
        if not case:raise ValueError('MISSING_EVENT_CLASS')
        values=case['metadata'].get('eventdata') or {}
        full=case['full_log'];changed=full
        for field,replacement in [('image','/tmp/wazuh-auditor-fixture'),('user','root'),('DestinationIp','203.0.113.87')]:
            value=values.get(field)
            if isinstance(value,str) and value and value in changed:
                changed=changed.replace(value,replacement,1)
        if changed==full:raise ValueError('SYNTHETIC_VARIATION_UNAVAILABLE')
        output.append(changed)
    return output

def load_candidate(base,cid):
    ident(cid)
    folder=base/'proposals/candidates'/cid
    if folder.is_symlink():raise ValueError('UNSAFE_CANDIDATE')
    manifest=read_json(folder/'manifest.json')
    if manifest['id']!=cid or manifest['type'] not in ('rule','decoder') or manifest.get('expected_results',{}).get('comparison') not in ('EXACT_EQUIVALENCE','DECLARED_EXPECTATIONS','DECODER_FIELD_RENAME','MITRE_REPLACEMENT'):
        raise ValueError('UNSUPPORTED_CANDIDATE_CONTRACT')
    if not 1<=len(manifest['changes'])<=8:raise ValueError('CHANGE_COUNT')
    files={}
    for row in manifest['changes']:
        rel=relative_xml(row['path'])
        if not re.fullmatch(r'[a-z0-9_.-]+\.xml',row['artifact']):raise ValueError('UNSAFE_ARTIFACT')
        path=folder/row['artifact']
        if path.is_symlink() or path.stat().st_size>2*1024*1024:raise ValueError('UNSAFE_ARTIFACT')
        raw=path.read_bytes()
        if rel in files or sha(raw)!=row['new_sha256']:raise ValueError('ARTIFACT_INTEGRITY')
        files[rel]=base64.b64encode(raw).decode()
    return folder,manifest,files

def verify_production(expected):
    current=lab_integrity.manifest()
    if current['errors'] or sha(canonical(current))!=expected:raise RuntimeError('PRODUCTION_BASELINE_CHANGED')
    return current

def compare_results(before,after,contract):
    if contract['comparison'] in ('DECODER_FIELD_RENAME','MITRE_REPLACEMENT'):
        from adaptive_xml import compare
        return compare(before,after,contract)
    delta=differences(before,after)
    if contract['comparison']=='EXACT_EQUIVALENCE':
        if delta:raise RuntimeError('SEMANTIC_RESULTS_CHANGED')
        return delta
    assertions=contract.get('assertions',[])
    if not isinstance(assertions,list) or not assertions:raise ValueError('DECLARED_EXPECTATIONS_REQUIRED')
    indexed={}
    for row in assertions:
        i=row['case_index']
        if type(i)is not int or not 0<=i<len(before) or i in indexed or row.get('role') not in ('positive','negative'):raise ValueError('INVALID_CASE_ASSERTION')
        expected=row['expected']
        if set(expected)!=set(before[i]) or any(not isinstance(expected[k],dict) or any(not isinstance(v,str) for v in expected[k].values()) for k in expected):raise ValueError('COMPLETE_EXPECTED_OUTPUT_REQUIRED')
        if sha(canonical(before[i]))!=row['baseline_sha256']:raise ValueError('ASSERTION_BASELINE_CHANGED')
        if after[i]!=expected:raise RuntimeError('DECLARED_EXPECTATION_FAILED')
        indexed[i]=row
    if {row['role'] for row in assertions}!={'positive','negative'}:raise ValueError('POSITIVE_AND_NEGATIVE_ASSERTIONS_REQUIRED')
    if any(row['case'] not in indexed for row in delta):raise RuntimeError('UNDECLARED_RESULT_CHANGE')
    return delta

def run(cid,base=BASE,activate=False):
    folder,manifest,files=load_candidate(base,cid)
    mh=manifest_hash(manifest)
    job='txn-'+uuid.uuid4().hex
    report={'version':'2.5.0','id':cid,'transaction_id':job,'time':now(),'manifest_sha256':mh,
            'engine_sha256':sha(Path(__file__).read_bytes()),
            'test_bundle_sha256':test_bundle(),
            'status':'HOLD','rollback_verified':False,'deployment_allowed':False,'steps':{},
            'privacy_review':'HOLD_FOR_HUMAN: private XML and raw evidence are never sent to Gemini.',
            'performance_scope':'Elapsed session time includes variable host I/O; no causal performance benefit claimed.'}
    private=safe_dir(base/'data/private/test-results'/job)
    journal=base/'database/candidate-transactions'/ (job+'.json')
    with locked(base/'database/lab-controller.lock'):
        try:
            # Recover interrupted predecessors before considering new operations.
            report['steps']['recovery']=rpc({'op':'recover','force':True})
            if lab_controller.health_check()['status']!='PASS':raise RuntimeError('SANDBOX_HEALTH')
            production=verify_production(manifest['production_fingerprint'])
            report['production_configuration_sha256']=configuration_fingerprint()
            sandbox=lab_integrity.manifest(remote=True)
            if sandbox['errors'] or production!=sandbox:raise RuntimeError('SYNC_REQUIRED_HOLD')
            report['steps']['sync']='UP_TO_DATE'
            report['steps']['baseline_regression']=regression()
            cases,evidence_hash=load_cases(base,manifest['evidence']['sample_id'])
            if evidence_hash!=manifest['evidence']['manifest_sha256'] or len(cases)!=manifest['evidence']['case_count']:raise ValueError('EVIDENCE_CHANGED')
            if len(cases)<manifest['expected_results']['minimum_cases']:raise ValueError('INSUFFICIENT_CASES')
            events=[c['full_log'] for c in cases]
            identities=[record_identity(c) for c in cases]
            extra=additional_cases(cases)
            events+=extra
            identities += [record_identity(next(c for c in cases if c['event_id']==eid)) for eid in ('1','3','5')]
            before,seconds=execute_events(events,identities,no_full_log_rules(),private/'baseline-unparsed.txt')
            from adaptive_xml import verify_source_fields
            verify_source_fields(before,cases,manifest['expected_results'])
            atomic(private/'baseline.json',before)
            report['steps']['baseline_cases']={'count':len(before),'historical':len(cases),'synthetic_dependency_variations':len(extra),'seconds':seconds,'sha256':sha(canonical(before))}
            verify_production(manifest['production_fingerprint'])
            if configuration_fingerprint()!=report['production_configuration_sha256']:raise RuntimeError('PRODUCTION_CONFIGURATION_CHANGED')
            snapshot=rpc({'op':'snapshot'})
            if snapshot['active']:raise RuntimeError('ACTIVE_TRANSACTION')
            snapshot_hash=sha(canonical(snapshot['files']))
            atomic(journal,{**report,'phase':'STARTING','sandbox_baseline_sha256':snapshot_hash})
            report['steps']['begin']=rpc({'op':'begin','id':job,'candidate_sha256':mh,'baseline_sha256':snapshot_hash,'changes':manifest['changes']})
            report['steps']['install']=rpc({'op':'install','id':job,'files':files})
            if activate:
                report['steps']['activation']=rpc({'op':'activate','id':job},timeout=450)
            atomic(journal,{**report,'phase':'INSTALLED'})
            rpc({'op':'heartbeat','id':job})
            after,seconds=execute_events(events,identities,no_full_log_rules(files),private/'candidate-unparsed.txt')
            atomic(private/'candidate.json',after)
            delta=compare_results(before,after,manifest['expected_results'])
            report['steps']['candidate_cases']={'count':len(after),'seconds':seconds,'sha256':sha(canonical(after)),'changed_cases':delta}
            report['steps']['candidate_regression']=regression()
            report['status']='TESTS_PASSED_ROLLBACK_PENDING'
        except Exception as e:
            report['error']=str(e) if isinstance(e,(ValueError,RuntimeError)) else type(e).__name__
        finally:
            try:
                # Even an SSH timeout during begin/install triggers an idempotent recovery.
                report['steps']['recovery_final']=rpc({'op':'recover','force':True})
                remaining=rpc({'op':'snapshot'})
                if remaining['active']:raise RuntimeError('PENDING_ROLLBACK')
                if 'snapshot_hash' in locals() and sha(canonical(remaining['files']))!=snapshot_hash:raise RuntimeError('SANDBOX_BASELINE_CHANGED')
                verify_production(manifest['production_fingerprint'])
                if 'production_configuration_sha256' in report and configuration_fingerprint()!=report['production_configuration_sha256']:raise RuntimeError('PRODUCTION_CONFIGURATION_CHANGED')
                if lab_regression.verify_integrity()[0]['status']!='PASS':raise RuntimeError('FINAL_INTEGRITY')
                report['steps']['final_regression']=regression()
                report['rollback_verified']=True
                if test_bundle()!=report['test_bundle_sha256']:
                    report['status']='HOLD';report['error']='TEST_BUNDLE_CHANGED'
            except Exception as e:
                report['rollback_error']=str(e) if isinstance(e,(ValueError,RuntimeError)) else type(e).__name__
                report['status']='ROLLBACK_UNCONFIRMED'
            if report['status']=='TESTS_PASSED_ROLLBACK_PENDING' and report['rollback_verified']:
                report['status']='TESTED_PENDING_HUMAN_REVIEW'
            report['finished']=now()
            atomic(journal,{**report,'phase':'COMPLETE' if report['rollback_verified'] else 'RECOVERY_REQUIRED'})
            atomic(folder/'test-report.json',report)
            atomic(folder/'state.json',{'id':cid,'manifest_sha256':mh,'status':report['status'],'time':now(),'rollback_verified':report['rollback_verified'],'deployment_allowed':False})
            atomic(base/'reports/candidate-test-latest.json',report)
    return report

def main():
    p=argparse.ArgumentParser();p.add_argument('id');p.add_argument('--base',type=Path,default=BASE);a=p.parse_args()
    r=run(a.id,a.base)
    print(json.dumps({k:r[k] for k in ('id','status','rollback_verified','manifest_sha256')}))
    return 0 if r['status']=='TESTED_PENDING_HUMAN_REVIEW' else 1

if __name__=='__main__':sys.exit(main())
