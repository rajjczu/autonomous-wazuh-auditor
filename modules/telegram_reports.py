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

def paragraphs(status,base=BASE):
    from operator_flow import brief
    return brief(base,'technical')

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
            result=emit('SPRAWOZDANIE_12H',status,paragraphs(status,base),base,sender)
            from operator_flow import brief
            from telegram_channels import send_alerts
            import monitor_store
            with monitor_store.connect(base) as db:
                alert_status=monitor_store.notice(db,'alert-brief:'+slot,'ALERT_BRIEF',lambda:[send_alerts(part) for part in chunks(brief(base,'alerts'))])
            result['alert_channel_status']=alert_status

            if base==BASE:
                from operator_flow import brief
                from monitor_store import connect,notice
                from approval_engine import security_token,policy,NoRedirect
                def send_alert_brief():
                    for part in chunks(brief(base,'alerts')):
                        payload={'chat_id':policy()['chat_id'],'text':part,'disable_web_page_preview':True}
                        req=urllib.request.Request('https://api.telegram.org/bot'+security_token()+'/sendMessage',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
                        with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as response:reply=json.load(response)
                        if reply.get('ok') is not True:raise RuntimeError('ALERT_BRIEF_SEND_FAILED')
                with connect(base) as db:notice(db,'alert-brief:'+slot,'ALERT_BRIEF',send_alert_brief)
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
