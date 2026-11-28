"""Independent bounded monitoring jobs; failure in one source does not hide another."""
import argparse,datetime as dt,json,time
from pathlib import Path
from auditor_common import BASE,atomic,locked,now,read_json
import monitor_store as store

def report(name,base=BASE):
    path=base/'reports'/(name+'.json')
    return read_json(path,16*1024*1024) if path.exists() else {}

def private_summary(base=BASE):
    from machine_telemetry import describe
    machine=report('machine-telemetry-latest',base);v=report('vulnerabilities-latest',base)
    text=f"PODATNOŚCI — stan {v.get('time','brak')}\nWpisy pakietów: {v.get('total_package_findings','?')}, CVE: {v.get('distinct_cves','?')}. Poziomy: {v.get('severity',{})}.\nHosty: {v.get('hosts',{})}.\nNowe od poprzedniego skanu: {v.get('new','?')}; niewidoczne teraz: {v.get('resolved_since_previous','?')}.\n"
    for row in v.get('top',[])[:3]:text+=f"\n{row['cve']} — host {row['agent'] or row['agent_id']}, {row['severity']}, CVSS {row['score']}. Pakiet {row['package']} {row['version']}.\n{row.get('recommendation','Sprawdź biuletyn dostawcy.')}\nŹródło: {row['reference']}\n"
    text+='\n/pdf — pełny raport opisowy oraz inwentarz. Potwierdzenie przez skaner nie oznacza wykorzystania luki. Dane pozostają na serwerze i w Twojej rozmowie.'
    return {'machine':('MASZYNA — pomiar '+str(machine.get('time'))+'\n'+describe(machine)+'\nProgi: CPU 95%/5 min; iowait 95%/10 min; dysk 98% z wysoką kolejką/opóźnieniem przez 10 min.') if machine else 'Brak aktualnego pomiaru maszyny.','vulnerabilities':text}

def report_paragraphs(base=BASE):
    machine=report('machine-telemetry-latest',base);v=report('vulnerabilities-latest',base);r=report('reference-updates-latest',base);s=report('security-alerts-latest',base)
    from machine_telemetry import describe
    return ['ZASOBY — LICZBY\n'+(describe(machine) if machine else 'Brak danych.')+f"\nPomiar {machine.get('time')}; szczyty 12h: {machine.get('history_12h')}",
      f"PODATNOŚCI\nPomiar {v.get('time')}; wpisy pakietów {v.get('total_package_findings','?')}, różne CVE {v.get('distinct_cves','?')}; poziomy {v.get('severity',{})}. Nowe {v.get('new','?')}, obecnie niewidoczne {v.get('resolved_since_previous','?')}.\nOpisy i zalecenia: /podatnosci; pełny raport /pdf u @ExampleReportBot.",
      f"DANE REFERENCYJNE\nKontrola {r.get('time')}: {r.get('status','brak danych')}; "+'; '.join(k+': '+str(x.get('version',x.get('status'))) for k,x in r.get('sources',{}).items()),
      f"ODDZIELNY KANAŁ ALERTÓW\nHigh/Critical wysyła @ExampleApprovalBot. Ostatni odczyt {s.get('time')}, nowych zdarzeń {s.get('new_events','?')}, opóźnienie odczytu {s.get('lag_seconds','?')} s. To dane cyklu, nie suma 12h."]

def jobs(mode,base=BASE):
    if mode=='fast':
        import machine_telemetry,security_watch
        return [('telemetry',lambda:machine_telemetry.run(base)),('alerts',lambda:security_watch.alerts(base))]
    if mode=='inventory':
        import security_watch,noise_review_cards
        return [('vulnerabilities',lambda:security_watch.vulnerabilities(base)),('noise_cards',lambda:noise_review_cards.run(base))]
    if mode=='references':
        import reference_updates
        return [('references',lambda:reference_updates.run(base))]
    if mode=='documents':return [('documents',lambda:documents(base))]
    raise ValueError('MODE')

def documents(base=BASE):
    from finding_report import build,send_document
    from telegram_reports import send
    decoder=report('decoder-intelligence-latest',base);cards=report('noise-review-cards-latest',base)
    identity={'vulnerabilities':report('vulnerabilities-latest',base).get('inventory_identity'),'duplicates':sorted((g['sha256'],sorted(r['file'] for r in g['definitions'])) for g in decoder.get('duplicates',[])),
              'noise':sorted((r['rule_id'],r['status']) for r in cards.get('cards',[]))}
    with store.connect(base) as db:
        key=store.key('finding-document-v1',identity);request=store.get(db,'pdf_request',0);handled=store.get(db,'pdf_handled',0)
        scheduled=request>handled
        vuln_request=store.get(db,'vulnerability_pdf_request',0);vuln_handled=store.get(db,'vulnerability_pdf_handled',0)
        if vuln_request>vuln_handled:
            build(base,kind='vulnerabilities')
            def deliver_vulnerabilities():
                send_document('vulnerability-latest.pdf',base)
                send_document('vulnerability-inventory-latest.json.gz',base)
            delivery=store.notice(db,'vulnerability-pdf-request:'+str(vuln_request),'VULNERABILITY_REPORT',deliver_vulnerabilities)
            store.put(db,'vulnerability_pdf_handled',vuln_request)
            if not scheduled:return {'status':delivery,'destination':'alerts'}
        known=db.execute('SELECT 1 FROM notices WHERE key=?',(key,)).fetchone()
        if not scheduled:return {'status':'ON_DEMAND_ONLY'}
        if not decoder and not scheduled:return {'status':'WAITING_FOR_INVENTORY'}
        meta=build(base)
        if scheduled:key='pdf-request:'+str(request)
        def deliver():
            send(f"WAZUH — RAPORT TECHNICZNY\nGrupy powielonych dekoderów: {len(decoder.get('duplicates',[]))}. Karty przeglądu FP: {len(cards.get('cards',[]))}.\nZałącznik opisuje pliki, definicje, stan zgód, blokady i zasoby. Raport podatności trafia osobno do kanału alarmowego. Nie wykonano zmian reguł.\nSHA-256 PDF: {meta['sha256']}")
            send_document('technical-latest.pdf',base)
        status=store.notice(db,key,'REPORT_DOCUMENT',deliver)
        if scheduled:store.put(db,'pdf_handled',request)
        return {**meta,'status':status}

def run(mode,base=BASE):
    with locked(base/'database'/('monitor-'+mode+'.lock')):
        results=[]
        for name,operation in jobs(mode,base):
            try:
                result=operation();source_status=result.get('status');results.append({'module':name,'status':'ERROR' if source_status in ('PARTIAL','ERROR','SEND_UNCERTAIN') else 'OK','source_status':source_status})
            except Exception as error:
                code=str(error) if str(error).startswith(('INDEXER_READ_','REFERENCE_')) else type(error).__name__
                results.append({'module':name,'status':'ERROR','error':code})
                from telegram_reports import send
                with store.connect(base) as db:
                    store.notice(db,'monitor-error:'+name+':'+code,'TECHNICAL_ERROR',lambda:send('WAZUH — PRZERWA W MONITORINGU\nModuł '+name+' nie zakończył odczytu: '+code+'. Poprzednich danych nie uznano za nowy poprawny pomiar. Sprawdź aktualność źródła w panelu.'))
        output={'time':now(),'status':'ERROR' if any(x['status']=='ERROR' for x in results) else 'OK','results':results}
        atomic(base/'reports'/('monitor-'+mode+'-latest.json'),output);return output

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['fast','inventory','references','documents']);a=p.parse_args()
    print(json.dumps(run(a.mode)));raise SystemExit(0)
