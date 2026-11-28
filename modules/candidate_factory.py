"""Deterministic approved templates only; never interprets AI patches or commands."""
import argparse
import difflib
import json
from pathlib import Path

from auditor_common import BASE,atomic,canonical,manifest_hash,now,read_json,safe_dir,sha
from raw_evidence_collector import load_cases
from wazuh_xml import loaded_paths,remove_redundant

def redundant_sysmon(base=BASE,wazuh=Path('/var/ossec'),sample_id=None):
    import lab_integrity
    source=wazuh/'etc/decoders/local_decoder.xml'
    reference=wazuh/'etc/decoders/decoder-linux-sysmon.xml'
    loaded=loaded_paths(wazuh,'decoder')
    if source not in loaded or reference not in loaded:raise ValueError('BOTH_FILES_NOT_CONFIGURED')
    original=source.read_bytes();reference_raw=reference.read_bytes()
    output,removed=remove_redundant(original.decode(),reference_raw.decode())
    if len(removed)!=58:raise ValueError('UNEXPECTED_REDUNDANCY_COUNT')
    if not sample_id:sample_id=read_json(base/'reports/raw-evidence-latest.json')['sample_id']
    cases,evidence_hash=load_cases(base,sample_id)
    if not all(any(c['event_id']==eid for c in cases) for eid in ('1','3','5')):raise ValueError('MISSING_EVENT_CLASS')
    production=lab_integrity.manifest()
    if production['errors']:raise ValueError('BASELINE_MANIFEST_ERRORS')
    payload=output.encode()
    identity=sha(canonical({'template':'remove-identical-sysmon-v1','base':sha(original),'new':sha(payload),'reference':sha(reference_raw),'evidence':evidence_hash}))[:24]
    cid='decoder-'+identity
    folder=safe_dir(base/'proposals/candidates'/cid)
    manifest={'schema':1,'id':cid,'type':'decoder','template':'remove-identical-sysmon-v1',
              'reason':'Remove 58 canonical-identical Sysmon definitions from local_decoder.xml while retaining all other definitions.',
              'task_id':'decoder:redundant-sysmon','changes':[{'path':'etc/decoders/local_decoder.xml','base_sha256':sha(original),'new_sha256':sha(payload),'artifact':'payload.xml'}],
              'production_fingerprint':sha(canonical(production)),
              'evidence':{'sample_id':sample_id,'manifest_sha256':evidence_hash,'case_count':len(cases),'historical':True,'representative':False},
              'dependency_analysis':{'definitions_removed':len(removed),'retained_file':'etc/decoders/decoder-linux-sysmon.xml','retained_sha256':sha(reference_raw),'both_files_configured':True,
                                     'runtime_duplicate_loading':'Requires baseline logtest warnings/runtime evidence; no assertion that duplicate alerts result.',
                                     'coverage':'Historical Event IDs 1,3,5 plus seven synthetic baseline cases; not all Sysmon event types.'},
              'test_plan':['production/sandbox integrity','baseline 7/7','authentic cases before/after','all fields/rules/levels/groups/MITRE equal','additional synthetic dependency and negative scenarios','candidate 7/7','rollback SHA-256','final 7/7'],
              'expected_results':{'comparison':'EXACT_EQUIVALENCE','required_event_ids':['1','3','5'],'minimum_cases':3,'unexpected_warnings':0,'rollback_required':True},
              'risk':'Private decoder change; partial event-type coverage; independent AI review prohibited by privacy. Human review required before production.',
              'rollback':'Durable sandbox snapshot plus independent 5-minute lease recovery; verify all file hashes and final baseline tests.',
              'approval_status':'PENDING_HUMAN_REVIEW','automatic_production_deployment':False}
    if (folder/'manifest.json').exists():
        if read_json(folder/'manifest.json')!=manifest or (folder/'payload.xml').read_bytes()!=payload:raise ValueError('IMMUTABLE_CANDIDATE_CONFLICT')
    else:
        atomic(folder/'payload.xml',payload,raw=True)
        atomic(folder/'change.diff',''.join(difflib.unified_diff(original.decode().splitlines(True),output.splitlines(True),fromfile='baseline/local_decoder.xml',tofile='candidate/local_decoder.xml')).encode(),raw=True)
        atomic(folder/'manifest.json',manifest)
    state={'id':cid,'manifest_sha256':manifest_hash(manifest),'status':'CANDIDATE_NOT_TESTED','time':now(),'deployment_allowed':False}
    if (folder/'state.json').exists():
        previous=read_json(folder/'state.json')
        if previous.get('id')!=cid or previous.get('manifest_sha256')!=manifest_hash(manifest):raise ValueError('CANDIDATE_STATE_MISMATCH')
        if previous.get('status')!='SUPERSEDED':return previous
    atomic(folder/'state.json',state)
    return state

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);a=p.parse_args()
    print(json.dumps(redundant_sysmon(a.base)))

if __name__=='__main__':main()
