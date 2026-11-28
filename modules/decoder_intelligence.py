"""Local decoder inventory. Findings are hypotheses until validated by Wazuh."""
import argparse
import collections
import json
from pathlib import Path
import re

from auditor_common import BASE,atomic,canonical,now,sha
from wazuh_xml import canonical_node,fragment,loaded_paths

def inventory(wazuh=Path('/var/ossec')):
    definitions=[];errors=[];hazards=[];orders=collections.Counter();hashes={}
    loaded={str(p) for p in loaded_paths(wazuh,'decoder')}
    for folder in ('ruleset/decoders','etc/decoders'):
        for p in sorted((wazuh/folder).glob('*.xml')):
            try:
                tree=fragment(p);hashes[str(p.relative_to(wazuh))]=sha(p.read_bytes())
                for i,n in enumerate(tree.iter('decoder')):
                    fields=[x.strip() for order in n.findall('order') for x in (order.text or '').split(',') if x.strip()]
                    orders.update(fields)
                    record={'file':str(p.relative_to(wazuh)),'index':i,'name':n.get('name'),'parent':n.findtext('parent'),
                            'sha256':sha(canonical(canonical_node(n))),'fields':fields,'loaded':str(p) in loaded}
                    definitions.append(record)
                    for node in n.findall('regex'):
                        regex=node.text or ''
                        if re.search(r'\([^)]*[+*][^)]*\)[+*]',regex):hazards.append({'kind':'NESTED_QUANTIFIER_REVIEW','file':record['file'],'decoder':record['name']})
                        if node.get('type') not in (None,'osregex','pcre2','osmatch'):hazards.append({'kind':'UNKNOWN_REGEX_TYPE','file':record['file'],'decoder':record['name']})
            except (OSError,ValueError) as e:errors.append({'file':str(p.relative_to(wazuh)),'kind':type(e).__name__})
            except Exception as e:
                import xml.etree.ElementTree as ET
                if not isinstance(e,ET.ParseError):raise
                errors.append({'file':str(p.relative_to(wazuh)),'kind':'XML_PARSE_REVIEW'})
    groups=collections.defaultdict(list);names=collections.defaultdict(list)
    for d in definitions:groups[d['sha256']].append(d);names[d['name']].append(d)
    duplicate=[{'sha256':key,'definitions':rows,'both_loaded':sum(x['loaded'] for x in rows)>1} for key,rows in groups.items() if len({x['file'] for x in rows})>1]
    conflicts=[{'name':key,'files':sorted({x['file'] for x in rows}),'kind':'MULTIPLE_VARIANTS_REVIEW'} for key,rows in names.items() if len({x['sha256'] for x in rows})>1 and len({x['file'] for x in rows})>1]
    case_variants=[]
    for field in orders:
        peers=sorted(x for x in orders if x.casefold()==field.casefold())
        if len(peers)>1 and peers not in case_variants:case_variants.append(peers)
    return {'version':'2.5.0','time':now(),'status':'HOLD' if errors else 'READY','definitions':definitions,
            'duplicates':duplicate,'conflicts':conflicts,'field_case_variants':case_variants,'regex_hypotheses':hazards,
            'parse_errors':errors,'file_sha256':hashes,'dynamic_checks':'Candidate engine verifies all fields, rules, groups, levels and MITRE against authentic samples; missing data types cannot be inferred from XML.',
            'scope':'Configured file loading, not proof of effective decoder runtime precedence or duplicate alerts.'}

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);a=p.parse_args()
    result=inventory();atomic(a.base/'reports/decoder-intelligence-latest.json',result)
    print(json.dumps({k:len(result[k]) for k in ('definitions','duplicates','conflicts','parse_errors')}))

if __name__=='__main__':main()
