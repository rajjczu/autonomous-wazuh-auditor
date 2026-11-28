"""Fail-closed Phase 1/2/3 parser; preserves every decoded field and rule attribute."""
import re

def parse(output, events, identities=None, no_full_log_rule_ids=()):
    if not isinstance(output,str) or not events:raise ValueError('MISSING_TEST_DATA')
    output=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',output)
    if re.search(r'(?m)^\s*(?:[\w.-]+:\s*)?(?:WARNING|ERROR|CRITICAL|FATAL)(?:\s*\(\d+\))?:',output,re.I):raise ValueError('UNEXPECTED_DIAGNOSTIC')
    blocks=re.split(r'(?m)^\s*\*\*Phase 1: Completed pre-decoding\.\s*$',output)
    if len(blocks)-1!=len(events):raise ValueError('CASE_COUNT_MISMATCH')
    header=blocks.pop(0)
    for line in header.splitlines():
        if line.strip() and not re.fullmatch(r'(?:Starting wazuh-logtest v[\w.]+|Type one log per line|wazuh-logtest:.*legacy.*)',line.strip(),re.I):
            raise ValueError('UNPARSED_HEADER')
    results=[]
    for index,(block,event) in enumerate(zip(blocks,events)):
        parts=re.split(r'(?m)^\s*\*\*Phase ([23]): Completed (?:decoding|filtering \(rules\))\.\s*$',block)
        if len(parts)!=5 or parts[1]!='2' or parts[3]!='3':raise ValueError('MISSING_PHASE')
        phases=[]
        for section in (parts[0],parts[2],parts[4]):
            values={}
            for line in section.splitlines():
                if not line.strip():continue
                if line.strip() in ('**Alert to be generated.','**Rule matched.'):continue
                m=re.fullmatch(r"\s*([^:\n]+): '(.*)'\s*",line)
                if not m:raise ValueError('UNPARSED_OUTPUT_LINE')
                key=m[1].strip()
                if key in values:raise ValueError('DUPLICATE_OUTPUT_KEY')
                values[key]=m[2]
            phases.append(values)
        echo=phases[0].pop('full event',None)
        if not phases[1].get('name'):raise ValueError('MISSING_DECODER')
        rule=phases[2]
        if not rule.get('id','').isdigit() or not rule.get('level','').isdigit() or 'groups' not in rule:
            raise ValueError('MISSING_RULE_FIELDS')
        if echo is not None:
            if echo!=event:raise ValueError('EVENT_ECHO_MISMATCH')
            phases[0]['event_verification']='EXACT_FULL_EVENT_ECHO'
        else:
            expected=identities[index] if identities and index<len(identities) else None
            required={'system.eventID','system.eventRecordID','system.systemTime'}
            if rule['id'] not in no_full_log_rule_ids or not isinstance(expected,dict) or not required<=set(expected):raise ValueError('UNEXPLAINED_MISSING_EVENT_ECHO')
            if any(not isinstance(v,str) or not v or phases[1].get(k)!=v for k,v in expected.items()):raise ValueError('SOURCE_RECORD_IDENTITY_MISMATCH')
            phases[0]['event_verification']='NO_FULL_LOG_WITH_EXACT_SOURCE_RECORD_IDENTITY'
        results.append({'predecoder':phases[0],'decoder':phases[1],'rule':rule})
    return results

def differences(before, after):
    if len(before)!=len(after) or not before:raise ValueError('INCOMPLETE_COMPARISON')
    return [{'case':i,'sections':[k for k in a if a[k]!=b.get(k)]} for i,(a,b) in enumerate(zip(before,after)) if a!=b]
