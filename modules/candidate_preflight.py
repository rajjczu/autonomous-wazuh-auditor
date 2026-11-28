#!/usr/bin/env python3
"""Local candidate preflight. No rule generation, API calls or production writes."""
import argparse, collections, datetime as dt, fcntl, hashlib, importlib.util, json, os, re, tempfile
from pathlib import Path

IDS = ('200151', '200152', '200153')
TAGS = ('if_sid', 'if_matched_sid', 'if_group', 'if_matched_group')

def tokens(s):
    return [x for x in re.split(r'[\s,]+', s or '') if x]

def inventory(wazuh, fragment):
    rules, errors, hashes = [], [], {}
    for directory in ('ruleset/rules', 'etc/rules'):
        root = wazuh / directory
        if not root.is_dir():
            errors.append({'path': str(root), 'error': 'MISSING_DIRECTORY'}); continue
        for path in sorted(root.glob('*.xml')):
            try:
                if path.is_symlink(): raise ValueError('Symlink not inspected')
                before = path.read_bytes()
                tree = fragment(path)
                if path.read_bytes() != before: raise ValueError('File changed during scan')
                hashes[str(path)] = hashlib.sha256(before).hexdigest()
                def walk(node, groups):
                    if node.tag == 'group': groups = groups | set(tokens(node.get('name')))
                    if node.tag == 'rule':
                        groups = groups | {g for n in node.findall('group') for g in tokens(n.text)}
                        rules.append({'id':node.get('id',''), 'file':str(path), 'level':node.get('level'), 'overwrite':node.get('overwrite'), 'groups':sorted(groups), 'conditions':{tag:[v for n in node.findall(tag) for v in tokens(n.text)] for tag in TAGS}})
                        return
                    for child in node: walk(child, groups)
                walk(tree, set())
            except Exception as exc:
                errors.append({'path':str(path),'error':type(exc).__name__})
    return rules, errors, hashes

def matches_sid(token, rid):
    if token.isdigit(): return token == rid
    m = re.fullmatch(r'(\d+)-(\d+)', token)
    return bool(m and rid.isdigit() and int(m[1]) <= int(rid) <= int(m[2]))

def closure(rules, seed):
    byid = collections.defaultdict(list)
    for r in rules: byid[r['id']].append(r)
    seen = {seed}; frontier = {seed}; edges = set()
    while frontier:
        groups = {g for rid in frontier for r in byid[rid] for g in r['groups']}
        new = set()
        for r in rules:
            for tag, vals in r['conditions'].items():
                for v in vals:
                    matched = any(matches_sid(v, rid) for rid in frontier) if tag.endswith('sid') else v in groups
                    if matched:
                        edges.add((r['id'], tag, v, r['file']))
                        if r['id'] not in seen: new.add(r['id'])
        seen |= new; frontier = new
    return byid[seed], sorted(seen-{seed}), [dict(zip(('rule_id','tag','target','file'), e)) for e in sorted(edges)]

def build(proposals, noise, rules, errors, hashes):
    ps = {r['task_id']:r for r in proposals['proposals']}
    profiles = {str(r['rule_id']):r for r in noise['rules']}
    output=[]
    for rid in IDS:
        p=ps.get('noise:'+rid,{}); n=profiles.get(rid,{}); prof=n.get('profile',{})
        definitions, deps, edges=closure(rules,rid)
        blockers=list(p.get('blockers',[]))
        if p.get('status') != 'DIAGNOSTIC_PLAN_READY': blockers.append('SOLUTION_NOT_READY')
        if len(definitions)!=1: blockers.append('RULE_DEFINITION_AMBIGUOUS_OR_MISSING')
        if errors: blockers.append('INVENTORY_INCOMPLETE')
        if not n: blockers.append('NO_NOISE_PROFILE')
        blockers.extend(['JOINT_EVENT_CONTEXT_REQUIRED','EFFECTIVE_RULE_TREE_NOT_VERIFIED','ISOLATED_REGRESSION_REQUIRED'])
        output.append({'rule_id':rid,'proposal_id':p.get('proposal_id'),'status':'HOLD','blockers':sorted(set(blockers)), 'count':n.get('count'), 'definitions':definitions,'potential_dependent_ids':deps,'dependency_edges':edges,'host_image_user_profile':prof.get('hosts',{}),'required_evidence':['Representative local events with jointly observed host, image, user and relevant behavior fields','Parent process and command context for process creation; destination and protocol for connection events; record identity for process termination','Verified normal behavior and negative scenarios for dependent detections'],'xml_generated':False,'deployment_allowed':False})
    return {'version':'2.1-preflight','time':dt.datetime.now(dt.timezone.utc).isoformat(),'noise_window_end':noise.get('end'),'files_scanned':len(hashes),'rules_scanned':len(rules),'parse_errors':errors,'file_sha256':hashes,'candidates':output,'scope':'Conservative lexical XML inventory; exact group names and numeric SID/ranges only. Does not resolve effective ruleset, group patterns or overrides. No XML generated or deployed.'}

def read(path,max_hours):
    age=(dt.datetime.now().timestamp()-path.stat().st_mtime)/3600
    if not -0.02 <= age <= max_hours: raise ValueError('Stale input: '+str(path))
    return json.loads(path.read_text())

def main():
    os.umask(0o077)
    ap=argparse.ArgumentParser(); ap.add_argument('--base',type=Path,default=Path('/opt/wazuh-auditor')); ap.add_argument('--wazuh',type=Path,default=Path('/var/ossec')); a=ap.parse_args()
    base=a.base; dest=base/'proposals/candidate-preflight-latest.json'
    with (dest.parent/'candidate-preflight.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('{"status":"BUSY"}'); return
        spec=importlib.util.spec_from_file_location('local_audit',base/'audit_v04.py'); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        p=read(base/'proposals/solution-engine-latest.json',0.5); n=read(base/'reports/noise-intelligence-24h.json',30)
        r,e,h=inventory(a.wazuh,mod.fragment); result=build(p,n,r,e,h)
        fd,tmp=tempfile.mkstemp(dir=dest.parent,prefix='.candidate-')
        try:
            with os.fdopen(fd,'w') as f: json.dump(result,f,ensure_ascii=False,indent=2)
            os.replace(tmp,dest)
        finally: Path(tmp).unlink(missing_ok=True)
        print(json.dumps({'report':str(dest),'files_scanned':len(h),'rules_scanned':len(r),'parse_errors':len(e),'candidates':[{'rule_id':x['rule_id'],'status':x['status'],'count':x['count'],'potential_dependencies':len(x['potential_dependent_ids']),'blockers':x['blockers']} for x in result['candidates']]},indent=2))
if __name__=='__main__': main()
