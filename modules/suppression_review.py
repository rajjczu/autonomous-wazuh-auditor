"""Local review of existing level-zero exceptions. Never changes a Wazuh rule."""
import json
from pathlib import Path
from auditor_common import BASE,atomic,now,sha
from wazuh_xml import fragment

IDS={'230007','230010','230011'}
IDENTITY={'eventdata.user','eventdata.image','eventdata.parentImage','eventdata.processGuid','eventdata.processId','data.eventdata.user','data.eventdata.image'}

def assess(node):
    fields=[n.get('name','') for n in node.findall('field')]
    parents=[p.strip() for n in node.findall('if_sid') for p in (n.text or '').split(',') if p.strip()]
    identity_only=bool(fields) and set(fields)<=IDENTITY
    return {'rule_id':node.get('id'),'level':node.get('level'),'parent_ids':parents,'field_names':fields,
            'risk':'BROAD_IDENTITY_CONTEXT_EXCEPTION' if node.get('level')=='0' and identity_only else 'CONTEXT_REVIEW_REQUIRED',
            'status':'HOLD_MANUAL_REVIEW','confirmed_false_positive':False,
            'scope':'Static predicates only. Existing path/user exceptions may create blind spots; rule ordering and dependent detections need controlled negative tests. No production change.'}

def review(base=BASE,wazuh=Path('/var/ossec')):
    path=wazuh/'etc/rules/local_rules.xml'
    rows=[assess(n) for n in fragment(path).iter('rule') if n.get('id') in IDS]
    report={'version':'2.5.0','time':now(),'status':'REVIEW_REQUIRED','source_sha256':sha(path.read_bytes()),'findings':rows,
            'missing_ids':sorted(IDS-{r['rule_id'] for r in rows}),'deployment_allowed':False}
    atomic(base/'reports/suppression-review-latest.json',report)
    return report

if __name__=='__main__':print(json.dumps(review()))
