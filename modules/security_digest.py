"""Informational alert/vulnerability channel. No technical operation menus or proposals."""
import datetime as dt
from auditor_common import BASE,read_json

def report(base,name):
    p=base/'reports'/(name+'.json')
    return read_json(p,16*1024*1024) if p.exists() else {}

def brief(base=BASE,query_alerts=True):
    v=report(base,'vulnerabilities-latest');watch=report(base,'security-alerts-latest')
    parts=['WAZUH — ALERTY I PODATNOŚCI']
    try:
        if not query_alerts:raise LookupError('NO_LIVE_QUERY')
        import alert_intelligence as ai
        end=dt.datetime.now(dt.timezone.utc);start=end-dt.timedelta(hours=12)
        data=ai.search({'size':0,'track_total_hits':True,'timeout':'60s','query':{'bool':{'filter':[{'range':{'timestamp':{'gte':start.isoformat(),'lt':end.isoformat()}}},{'range':{'rule.level':{'gte':12}}}]}},'aggs':{'levels':ai.terms('rule.level',20),'hosts':ai.terms('agent.name',15),'rules':ai.terms('rule.id',15)}})
        if data['hits']['total']['relation']!='eq':raise ValueError('INEXACT_ALERT_TOTAL')
        levels=data['aggregations']['levels']['buckets'];critical=sum(x['doc_count'] for x in levels if int(x['key'])>=15);high=sum(x['doc_count'] for x in levels if 12<=int(x['key'])<15)
        parts.append(f'ALERTY / OSTATNIE 12h\nHigh: {high}; Critical: {critical}.\nHosty z alertami: '+', '.join(str(x['key'])+': '+str(x['doc_count']) for x in data['aggregations']['hosts']['buckets'])+'.\nPoziom alertu wymaga oceny kontekstu; nie dowodzi samodzielnie włamania.')
    except Exception:
        parts.append(f"ALERTY\nPełne podsumowanie 12h chwilowo niedostępne. Ostatni odczyt: {watch.get('time','brak')}; nowych zdarzeń w tym cyklu: {watch.get('new_events','?')}; opóźnienie: {watch.get('lag_seconds','?')} s. Braku danych nie uznano za zero alertów.")
    severity=v.get('severity',{})
    parts.append(f"PODATNOŚCI HOSTÓW\nPomiar {v.get('time','brak')}. Wpisy pakietów: {v.get('total_package_findings','?')}; różne CVE: {v.get('distinct_cves','?')}.\nCritical: {severity.get('Critical',0)}, High: {severity.get('High',0)}, Medium: {severity.get('Medium',0)}, Low: {severity.get('Low',0)}.\nNowe od poprzedniego odczytu inwentarza: {v.get('new','?')}; obecnie niewidoczne: {v.get('resolved_since_previous','?')}. To przypisania skanera, nie potwierdzone ataki.")
    parts.append('CVE to numer publicznie opisanej luki. Przypisanie pakietu nie potwierdza ani dostępnej podatnej usługi, ani włamania.')
    from vulnerability_explanations import cards
    groups=v.get('vulnerability_cards')
    if not isinstance(groups,list):
        groups=cards(v.get('top',[]),limit=3,base=base)
        if groups:parts.append('Zakres maszyn poniżej pochodzi z listy priorytetowej; pełny inwentarz wymaga aktualnego raportu podatności.')
    parts.extend(c['text'] for c in groups[:3])
    parts.append('Ten kanał służy do informowania o zagrożeniach i podatnościach. Obsługa rozwiązań, Problemy i Propozycje: @ExampleReportBot.')
    return parts
