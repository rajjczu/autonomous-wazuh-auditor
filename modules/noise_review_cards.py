"""Evidence cards for frequent noncritical alerts. Volume never proves a false positive."""
import json,re
from pathlib import Path
from auditor_common import BASE,atomic,now,read_json
from wazuh_xml import loaded_paths,fragment
import alert_intelligence as ai

def rule_tree(wazuh=Path('/var/ossec')):
    rules={}
    for path in loaded_paths(wazuh,'rule'):
        for node in fragment(path).iter('rule'):
            rid=node.get('id')
            if not rid:continue
            parents=[x for n in node if n.tag in ('if_sid','if_matched_sid') for x in re.findall(r'\d+',n.text or '')]
            # Group/frequency relationships make automatic suppression unsafe.
            rules[rid]={'level':int(node.get('level','0')),'parents':parents,'file':str(path.relative_to(wazuh)),
                        'groups':[n.text for n in node if 'group' in n.tag],'description':node.findtext('description','')[:300]}
    return rules

def descendants(rid,rules):
    found=set();todo=[rid]
    while todo:
        parent=todo.pop()
        for child,row in rules.items():
            if child not in found and parent in row['parents']:found.add(child);todo.append(child)
    found.discard(rid);return sorted(found)

def card(row,rules,profile=None):
    rid=str(row['rule_id']);children=descendants(rid,rules);high=[x for x in children if rules[x]['level']>=12]
    levels=row.get('levels',[])
    blocked=bool(high) or not levels or max(levels)>=12 or rid not in rules
    return {'rule_id':rid,'count':row['count'],'window_hours':24,'levels':levels,'hosts':row.get('hosts',[]),'rule':rules.get(rid),
      'descendants':children,'high_descendants':high,'profile':profile or {},'confirmed_false_positive':False,
      'status':'BLOCKED_HIGH_OR_UNKNOWN_DEPENDENCIES' if blocked else 'FP_REVIEW_REQUIRED',
      'proposed_action':'Przygotować w sandboxie wąski wyjątek potomny dopiero po potwierdzeniu FP; obecnie brak zgody i pełnego zakresu pól.',
      'required_scope':['potwierdzony właściciel i cel procesu','pełna ścieżka obrazu oraz podpis/hash','host z pola faktycznie dekodowanego przez Wazuh, nie agent.id jako <field>','konto i kontekst zdarzenia','dokładne stabilne warunki; żadnych .* dla całej reguły'],
      'positive_tests':['historyczne potwierdzone FP spełniające wszystkie warunki','przypadki brzegowe pól i wielkości liter'],
      'negative_tests':['inna ścieżka lub konto','inny host','podejrzany proces rodzicielski','wszystkie zależne detekcje, zwłaszcza high/critical','weryfikacja korelacji grupowej i okien czasowych'],
      'missing_evidence':['ręczne potwierdzenie FP','autentyczne zanonimizowane próbki dodatnie i ujemne','pełne zależności grupowe/korelacyjne'],
      'xml_status':'WITHHELD_UNTIL_SCOPE_AND_FP_CONFIRMED','deployment_allowed':False}

def run(base=BASE):
    report=read_json(base/'reports/alert-intelligence-24h.json');tree=rule_tree()
    noise_path=base/'reports/noise-intelligence-24h.json';profiles=read_json(noise_path).get('rules',[]) if noise_path.exists() else []
    rows=[r for r in report.get('rules',[]) if r['count']>=1000 and r.get('levels') and max(r['levels'])<12]
    cards=[card(r,tree,next((x.get('profile') for x in profiles if str(x.get('rule_id'))==str(r['rule_id'])),{})) for r in rows]
    result={'time':now(),'source_time':report.get('time'),'status':'REVIEW','cards':cards,'scope':'Najczęstsze reguły z istniejących agregatów top-N. Nie jest to pełny przegląd wszystkich reguł; liczność nie dowodzi FP. Nie wdraża wyjątków.'}
    atomic(base/'reports/noise-review-cards-latest.json',result)
    return result

if __name__=='__main__':print(json.dumps({'cards':len(run()['cards'])}))
