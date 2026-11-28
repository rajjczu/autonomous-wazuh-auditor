"""Readable 12-hour reports and deduplicated important events via the existing notifier bot."""
import argparse,datetime as dt,json,time,urllib.request
from pathlib import Path
from zoneinfo import ZoneInfo
from auditor_common import BASE,atomic,canonical,locked,now,read_json,sha
from auditor_status import build_status

ZONE=ZoneInfo('Europe/Warsaw')
LABELS={'OK':'poprawnie','PASS':'zaliczone','REHEARSAL_PASS':'zaliczona','HOLD':'ocena wstrzymana','REVIEW':'do sprawdzenia','ERROR':'błąd','FAIL':'niezaliczone','UP_TO_DATE':'zgodny','SYNCED':'zsynchronizowany','PENDING':'oczekuje na decyzję','APPROVED':'zaakceptowano','REJECTED':'odrzucono','DEFERRED':'odłożono','TESTED_PENDING_HUMAN_REVIEW':'testy zaliczone; potrzebna decyzja'}

def label(value):return LABELS.get(value,value or 'brak danych')
def stamp(value):
    try:return dt.datetime.fromisoformat(value).astimezone(ZONE).strftime('%d.%m %H:%M')
    except (ValueError,TypeError):return 'brak danych'

def paragraphs(status):
    counts=status['task_counts'];checks=status['checks'];health=status['health'];diagnostics=health.get('manager_diagnostics',{})
    text=['WAZUH — SPRAWOZDANIE DLA CIEBIE\nStan na '+stamp(status['generated'])+' (czas polski).',
          'TERAZ\n'+status['runtime']['activity']+'.\nOstatni zakończony cykl: '+label(status['cycle']['status'])+', '+stamp(status['cycle']['finished'])+'.\nOstatni zapis poprawnej pętli: '+stamp(status['cycle']['last_success'])+'.',
          f'KOLEJKA SPRAW\nAktywne ustalenia: {status["open_present"]}. Priorytety: P1 {counts["P1"]}, P2 {counts["P2"]}, P3 {counts["P3"]}. To lista spraw do analizy, nie liczba ataków. Starsze niewidoczne w ostatniej obserwacji: {status["open_historical"]}.',
          'WYNIKI ZAPISANYCH KONTROLI\n'+ '\n'.join(title+': '+label(checks[key].get('status'))+(' ('+str(checks[key]['tests_run'])+' testów)' if 'tests_run' in checks[key] else '')+'; '+stamp(checks[key].get('finished') or checks[key].get('time')) for key,title in [('unit_tests','Testy jednostkowe'),('rehearsal','Próba wdrożenia w sandboxie'),('recovery','Odzyskiwanie po przerwaniu kontrolera'),('sync','Synchronizacja sandboxa'),('sandbox','Integralność plików sandboxa')])+'.\nTo ostatnie zapisane wyniki; nie oznaczają wykonania wszystkich testów w każdym cyklu.']
    recent=[x for x in status['history'] if x['action'] not in ('PRIORITY_CHANGED','NOT_OBSERVED') and 0<=time.time()-dt.datetime.fromisoformat(x['time']).timestamp()<=12*3600]
    text.append('CO ZAPISANO W OSTATNICH 12 GODZINACH\n'+ ('\n'.join('• '+stamp(x['time'])+' — '+x['description']+': '+x['title'] for x in recent[:8]) if recent else 'Brak nowych ważnych wpisów w historii zadań.'))
    tasks=[x for x in status['tasks'] if x['present']]
    if tasks:
        text.append('ZNALEZIONE SPRAWY — CO OZNACZAJĄ\n'+ '\n'.join('• ['+x['priority']+'] '+x['title']+': '+x.get('explanation',x['description']) for x in tasks[:15]))
        if len(tasks)>15:text.append(f'Pozostałe sprawy ({len(tasks)-15}) są dostępne w panelu.')
    for candidate in status['candidates']:
        approval=candidate.get('approval',{});decision='termin minął' if approval.get('expired') else label(approval.get('status',candidate['status']))
        if approval.get('version_current') is False:decision='raport testu zmienił się; poprzednia wiadomość nie upoważnia nowej wersji'
        text.append('PROPOZYCJA DLA CIEBIE\n'+candidate['title']+'.\n'+candidate['benefit']+'\nTesty: '+label(candidate['test_status'])+'. Odtworzenie sandboxa: '+('potwierdzone' if candidate['rollback_verified'] else 'niepotwierdzone')+'.\nRyzyko: '+candidate['risk']+'\nDecyzja: '+decision+'.\nPrzyciski są w rozmowie @ExampleApprovalBot: '+status['links']['approvals_bot']+'\nTo inny bot niż ten wysyłający to sprawozdanie. Pierwsze wdrożenie produkcyjne wymaga dodatkowej zgody.')
    bad=[x['name'] for x in status['cycle']['steps'] if x['status']!='OK']
    production=status.get('production',{});requests=production.get('requests',[])
    from auditor_bot import production_label
    from production_workflow import reason
    text.append('WYKONANIE ZMIAN PRODUKCYJNYCH\nProces: '+('włączony' if production.get('enabled') else 'wyłączony')+'. Po akceptacji propozycji użyj /produkcja u @ExampleApprovalBot i osobno kliknij „Uruchom na produkcji”.\n'+('\n'.join(production_label(row['status'])+' — '+row['candidate_id']+('; '+reason(row['error_code']) if row.get('error_code') else '') for row in requests[:3]) if requests else 'Nie ma jeszcze zapisanych zleceń produkcyjnych.'))
    if production.get('readiness')=='BLOCKED':text.append('OSTATNIA KONTROLA GOTOWOŚCI PRODUKCJI\nWdrożenie zablokowane: '+('testy zgłaszają brak wpisów MITRE w bazie Wazuh.' if production.get('mitre_blocker') else 'testy produkcyjne nie zostały zaliczone.')+' Zgoda nie omija tej kontroli. Kontrola: '+stamp(production.get('readiness_time'))+'.')
    text.append('BŁĘDY I OGRANICZENIA\n'+('Kroki wymagające sprawdzenia: '+', '.join(bad)+'.' if bad else 'Brak błędów wykonania kroków w ostatnim zapisanym cyklu.')+
                '\nOstatnia kontrola managera: '+str(diagnostics.get('errors','?'))+' błędów i '+str(diagnostics.get('warnings','?'))+' ostrzeżeń / 10 min; pomiar '+stamp(health.get('time'))+'.'+
                '\nOcena skuteczności: '+label(health.get('assessment',{}).get('status'))+'. Bez wdrożenia i kontrolowanych prób nie można potwierdzić poprawy.'+
                f'\nWdrożenia produkcyjne zapisane przez audytora: {status["deployments"]["successful"]}.')
    if status['warnings']:text.append('NIEPEŁNE DANE\n'+'\n'.join(status['warnings']))
    text.append('SZCZEGÓŁY I HISTORIA\n'+status['links']['dashboard']+'\nSprawozdania: @ExampleReportBot, codziennie 08:00 i 20:00.\nOpisy pojęć: '+status['explanations']['source']+'. Fakty i liczby dołączono lokalnie; prywatnych danych nie wysłano do modelu.')
    return text

def chunks(parts,maximum=3500):
    result=[];current=''
    for paragraph in parts:
        lines=paragraph.splitlines();block=''
        for line in lines:
            if len(line)>maximum-100:raise ValueError('REPORT_LINE_TOO_LONG')
            if block and len(block)+len(line)+1>maximum-100:
                if current:result.append(current);current=''
                result.append(block);block=line
            else:block+=('\n' if block else '')+line
        if current and len(current)+len(block)+2>maximum-100:result.append(current);current=block
        else:current+=('\n\n' if current else '')+block
    if current:result.append(current)
    if len(result)>6:raise ValueError('REPORT_TOO_LONG')
    return [f'[{i+1}/{len(result)}] '+value if len(result)>1 else value for i,value in enumerate(result)]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def send(text):
    config=read_json('/etc/wazuh-auditor/telegram.json',16384)
    req=urllib.request.Request('https://api.telegram.org/bot'+config['bot_token']+'/sendMessage',data=json.dumps({'chat_id':config['chat_id'],'text':text,'disable_web_page_preview':True}).encode(),headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as response:result=json.load(response)
    except Exception:raise RuntimeError('TELEGRAM_REPORT_SEND_FAILED') from None
    row=result.get('result',{})
    if result.get('ok') is not True or type(row.get('message_id'))is not int or str(row.get('chat',{}).get('id'))!=str(config['chat_id']):raise RuntimeError('TELEGRAM_REPORT_NOT_VERIFIED')
    return row['message_id']

def events(status):
    result={}
    if status['cycle']['status']=='ERROR':result['orchestrator-error']='Nie udało się zakończyć cyklu audytora. Sprawdź ostatnie kroki w panelu.'
    if status['task_counts']['P1']:result['critical-tasks']='W kolejce są sprawy P1 wymagające pilnej analizy.'
    for key,title in [('recovery','odzyskiwanie sandboxa'),('sandbox','integralność sandboxa')]:
        if status['checks'][key].get('status') in ('FAIL','ERROR','ROLLBACK_UNCONFIRMED','FAIL_MANUAL_RECOVERY_REQUIRED'):result['failed-'+key]='Nieprawidłowy wynik: '+title+'. Nowe zmiany laboratoryjne wymagają wyjaśnienia.'
    for candidate in status['candidates']:
        approval=candidate.get('approval',{})
        if approval.get('status')=='PENDING' and not approval.get('expired') and approval.get('version_current'):
            result['proposal:'+candidate['id']+':'+str(candidate['report_sha256'])]='Nowa propozycja do oceny: '+candidate['title']+'.\nTesty: '+label(candidate['test_status'])+'.\nPrzyciski znajdziesz w INNEJ rozmowie: @ExampleApprovalBot\n'+status['links']['approvals_bot']
    return result

def emit(kind,status,parts,base=BASE,sender=send):
    receipt={'time':now(),'kind':kind,'status':'SENDING','message_ids':[],'destination_bot':'ExampleReportBot','next_reports':'08:00 i 20:00 Europe/Warsaw','payload_sha256':sha(canonical(parts))}
    atomic(base/'reports/telegram-report-latest.json',receipt)
    for part in chunks(parts):
        try:
            receipt['message_ids'].append(sender(part));atomic(base/'reports/telegram-report-latest.json',receipt)
        except Exception as error:
            receipt.update(status='SEND_UNCERTAIN',error_type=type(error).__name__);atomic(base/'reports/telegram-report-latest.json',receipt);return receipt
    receipt.update(status='SENT',finished=now());atomic(base/'reports/telegram-report-latest.json',receipt)
    return receipt

def run(mode='check',base=BASE,sender=send):
    with locked(base/'database/telegram-report.lock'):
        state_path=base/'database/telegram-report-state.json';state=read_json(state_path) if state_path.exists() else {'events':[],'slots':[]}
        status=build_status(base);current=events(status);local=dt.datetime.now(ZONE);slot=local.strftime('%Y-%m-%d')+('AM' if 8<=local.hour<20 else 'PM')
        if mode=='daily':
            # Calendar invokes exactly 08/20; a persistent timer may catch up later.
            if local.hour<8:slot=(local-dt.timedelta(days=1)).strftime('%Y-%m-%d')+'PM'
            if slot in state['slots']:return {'status':'ALREADY_SENT_OR_RESERVED'}
        if mode in ('daily','now'):
            state['slots']=(state['slots']+[slot])[-30:];atomic(state_path,state)
            result=emit('SPRAWOZDANIE_12H',status,paragraphs(status),base,sender)
            if result['status']=='SENT':state['events']=list(current);state['last_report']=now();atomic(state_path,state)
            return result
        new=[message for key,message in current.items() if key not in state['events']]
        if not new:
            if set(state['events'])!=set(current):state['events']=list(current);atomic(state_path,state)
            return {'status':'NO_NEW_EVENTS'}
        state['events']=list(current);atomic(state_path,state)
        return emit('WAZNE_ZDARZENIE',status,['WAZUH — WAŻNE ZDARZENIE',*new,'Stan i historia: '+status['links']['dashboard']],base,sender)

def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['check','daily','now','preview']);p.add_argument('--base',type=Path,default=BASE);args=p.parse_args()
    if args.mode=='preview':print('\n\n'.join(paragraphs(build_status(args.base))));return
    print(json.dumps(run(args.mode,args.base)))

if __name__=='__main__':main()
