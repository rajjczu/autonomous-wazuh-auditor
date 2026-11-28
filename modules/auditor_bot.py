"""Auditor-only Telegram poller for the existing bot account. No host-control actions."""
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import time
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

PANEL='http://192.0.2.15:8788/'
SOCKET='/run/wazuh-auditor/approval.sock'
ZONE=ZoneInfo('Europe/Warsaw')
COMMANDS=[('help','Obsługa problemów i propozycji'),('problemy','Wszystkie wykryte problemy'),('propozycje','Tylko zmiany gotowe do wykonania'),('maszyna','Obciążenie i kolejki'),('pdf','Pełny raport PDF'),('status','Bieżący stan'),('historia','Wyniki działań'),('decyzja','Zapisane decyzje')]
LABELS={'APPROVED':'ZAAKCEPTOWANO','REJECTED':'ODRZUCONO','DEFERRED':'ODŁOŻONO','PENDING':'OCZEKUJE NA DECYZJĘ','CONSUMED':'ZGODA WYKORZYSTANA','OK':'poprawnie','PASS':'zaliczone','HOLD':'ocena wstrzymana','REVIEW':'do sprawdzenia','ERROR':'błąd','FAIL':'niezaliczone','TESTED_PENDING_HUMAN_REVIEW':'testy zaliczone; potrzebna decyzja'}
HELP='WAZUH — PROBLEMY I GOTOWE PROPOZYCJE\n\nProblemy — co wykryto, jaki to ma wpływ i jak można to rozwiązać. Są tu także sprawy czekające na diagnozę albo testy.\n\nPropozycje — tylko konkretne zmiany, które agent przygotował i potrafi wykonać. Dostaniesz opis rozwiązania, pliki, wpływ, ryzyko i testy. Przycisk „Zatwierdź i wykonaj” zapisuje jedną zgodę i uruchamia proces wykonawczy. Nie potrzebujesz drugiej komendy ani pisania do Codex. Wynik: wykonano, cofnięto albo zatrzymano z podanym powodem.\n\nNiegotowe lub zablokowane zmiany nie dostają przycisku. Gdy lista propozycji jest pusta, sprawdź „Problemy”.\n\n/problemy — wszystkie ustalenia\n/propozycje — gotowe zmiany\n/status — co agent robi teraz\n/decyzja — zapis decyzji i wyniki wykonania\n/historia — historia pracy\n/maszyna — pełne liczby zasobów\n/podatnosci — zleć raport do kanału alarmowego\n/pdf — raport problemów technicznych PDF, zwykle do 5 minut\n\nSprawozdanie 08:00 i 20:00: problem → wpływ → rozwiązanie. High/Critical są zgłaszane pilnie.\nTen bot: obsługa rozwiązań, Problemy i Propozycje. Kanał informacyjny — High/Critical i podatności: @ExampleApprovalBot.\nPanel: '+PANEL

class APIError(RuntimeError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def log(event,**fields):
    print(json.dumps({'event':event,**fields}),flush=True)

class Telegram:
    def __init__(self,token):self._token=token;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def call(self,method,payload):
        if method not in ('sendMessage','answerCallbackQuery','editMessageReplyMarkup','getUpdates','getMe','setMyCommands'):raise ValueError('BOT_METHOD_NOT_ALLOWED')
        req=urllib.request.Request('https://api.telegram.org/bot'+self._token+'/'+method,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
        try:
            with self.opener.open(req,timeout=40 if method=='getUpdates' else 20) as response:
                raw=response.read(2*1024*1024+1)
            if len(raw)>2*1024*1024:raise APIError('RESPONSE_TOO_LARGE')
            result=json.loads(raw)
            if result.get('ok') is not True:raise APIError('TELEGRAM_REJECTED')
            return result['result']
        except urllib.error.HTTPError as error:raise APIError('TELEGRAM_'+method+'_HTTP_'+str(error.code)) from None
        except APIError:raise
        except Exception:raise APIError('TELEGRAM_'+method+'_FAILED') from None

def gateway(payload):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(45);client.connect(SOCKET);client.sendall(json.dumps(payload).encode()+b'\n');raw=b''
        while b'\n' not in raw:
            part=client.recv(4096)
            if not part:break
            raw+=part
            if len(raw)>32768:raise ValueError('GATEWAY_RESPONSE_TOO_LARGE')
    return json.loads(raw)

def fetch_status():
    req=urllib.request.Request(PANEL+'api/status')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(req,timeout=10) as response:raw=response.read(256*1024+1)
    if len(raw)>256*1024:raise ValueError('STATUS_TOO_LARGE')
    result=json.loads(raw)
    if result.get('schema')!=1:raise ValueError('STATUS_SCHEMA')
    return result

def label(value):return LABELS.get(value,value or 'brak danych')
def stamp(value):
    try:
        value=dt.datetime.fromtimestamp(value,dt.timezone.utc) if isinstance(value,(int,float)) else dt.datetime.fromisoformat(value)
        return value.astimezone(ZONE).strftime('%d.%m %H:%M:%S')
    except (ValueError,TypeError):return 'brak danych'

def format_decisions(result):
    rows=result.get('decisions',[])
    if not rows:return 'DECYZJE\nNie ma jeszcze zapisanej propozycji ani decyzji.\nPanel: '+PANEL
    out=['OSTATNIE DECYZJE — ODCZYT Z BAZY']
    for row in rows[:3]:
        out.append(label(row['status'])+'\nWersja: '+row['candidate_id']+'\nZapisano: '+stamp(row.get('decision_time'))+'\nWażność do: '+stamp(row['expires'])+(' (termin minął)' if row.get('expired') else '')+'\nSHA-256: '+row['manifest_sha256'])
    out.append('WDROŻENIA PRODUKCYJNE')
    for row in result.get('production',{}).get('requests',[])[:3]:
        out.append(production_label(row['status'])+'\nKandydat: '+row['candidate_id']+'\nZlecenie: '+row['id']+('\nPowód: '+row['error_code'] if row.get('error_code') else '')+('\nOkno do: '+stamp(row['window_end']) if row.get('window_end') else '')+('\nWysyłka wyniku niepotwierdzona.' if row.get('notification_status') in ('SENDING','SEND_UNCERTAIN') else ''))
    out.append('Gotowe zmiany: /propozycje. Jeden przycisk „Zatwierdź i wykonaj” uruchamia proces.\nPanel: '+PANEL)
    return '\n\n'.join(out)

def production_label(value):
    return {'SENDING':'Przygotowanie zgody','SEND_UNCERTAIN':'Wysyłka zgody niepotwierdzona','PENDING':'CZEKA NA ZGODĘ PRODUKCYJNĄ','QUEUED':'ZGODA PRODUKCYJNA ZAPISANA — CZEKA W KOLEJCE','RUNNING':'SPRAWDZANIE WARUNKÓW','APPLYING':'TRWA WDROŻENIE','DEPLOYED':'WDROŻONO','ROLLED_BACK':'COFNIĘTO ZMIANĘ','BLOCKED':'WDROŻENIE ZATRZYMANE','EXPIRED':'ZGODA WYGASŁA','CANCELLED':'WDROŻENIE ANULOWANE','RECOVERY_REQUIRED':'WYMAGA SPRAWDZENIA PO PRZERWANIU','SUPERSEDED':'WERSJA ZGODY ZASTĄPIONA'}.get(value,value)

def format_status(view):
    counts=view['task_counts'];unit=view['checks']['unit_tests']
    ready=view.get('production',{});blocked='\nOstatnia kontrola gotowości: ZABLOKOWANE'+(' — błędy odczytu technik MITRE przez managera.' if ready.get('mitre_blocker') else '.') if ready.get('readiness')=='BLOCKED' else ''
    production=view.get('production',{}).get('requests',[])
    return ('WAZUH — BIEŻĄCY STAN\n'+view['runtime']['activity']+'\nOstatni cykl: '+label(view['cycle']['status'])+', '+stamp(view['cycle'].get('finished'))+
            f'\nAktywne sprawy: {view["open_present"]} (P1: {counts["P1"]}, P2: {counts["P2"]}, P3: {counts["P3"]}).'+
            '\nTesty jednostkowe: '+label(unit.get('status'))+'; wykonano '+str(unit.get('tests_run','?'))+'.'+
            '\nWdrożenia produkcyjne zapisane przez audytora: '+str(view['deployments']['successful'])+'.'+blocked+('\nOstatnie zlecenie: '+production_label(production[0]['status']) if production else '')+'\nPomiar: '+stamp(view['generated'])+'\nPanel: '+PANEL)

def format_command(command,view):
    if command=='/status':return format_status(view)
    if command=='/zadania':
        rows=[x for x in view['tasks'] if x['present']]
        return 'SPRAWY DO ANALIZY\nTo lista ustaleń, nie liczba ataków.\n\n'+('\n\n'.join('['+x['priority']+'] '+x['title']+'\n'+x['description'] for x in rows[:15]) if rows else 'Brak bieżących ustaleń w dostępnym odczycie.')+'\n\nPanel: '+PANEL
    if command=='/historia':return 'OSTATNIE DZIAŁANIA\n\n'+('\n\n'.join(stamp(x['time'])+' — '+x['description']+'\n'+x['title'] for x in view['history'][:10]) or 'Brak dostępnych wpisów.')+'\n\nPełniejszy podgląd: '+PANEL
    if command=='/propozycje':
        parts=['PROPOZYCJE DLA CIEBIE']
        for row in view['candidates'][:5]:
            approval=row.get('approval',{});parts.append(row['title']+'\n'+row['benefit']+'\nTesty: '+label(row['test_status'])+'\nOdtworzenie sandboxa: '+('potwierdzone' if row['rollback_verified'] else 'niepotwierdzone')+'\nRyzyko: '+row['risk']+'\nStan: '+label(approval.get('status',row['status']))+'\nWersja: '+row['id'])
        if not view['candidates']:parts.append('Brak dostępnych kandydatów.')
        parts.append('Przyciski są pod wiadomością z konkretną propozycją.\nPanel: '+PANEL);return '\n\n'.join(parts)
    if command=='/raport':return format_status(view)+'\n\n'+format_command('/zadania',view)+'\n\n'+format_command('/propozycje',view)
    return HELP

class Bot:
    def __init__(self,token,allowed_id,api=None,read_status=fetch_status,rpc=gateway,channel='technical'):
        if type(allowed_id)is not int or allowed_id<=0:raise ValueError('PRIVATE_APPROVER_REQUIRED')
        self.channel=channel
        self.allowed=allowed_id;self.api=api or Telegram(token);self.read_status=read_status;self.rpc=rpc
    def send(self,text,remove_keyboard=False,menu=False):
        lines=text.splitlines();parts=[];current=''
        for line in lines:
            line=line[:3300]
            if current and len(current)+len(line)+1>3500:parts.append(current);current=''
            current+=('\n' if current else '')+line
        if current:parts.append(current)
        if len(parts)>6:parts=parts[:5]+['Pełna treść przekracza limit wiadomości. Dalsze szczegóły: '+PANEL]
        ids=[]
        for i,part in enumerate(parts):
            data={'chat_id':self.allowed,'text':part,'disable_web_page_preview':True}
            if remove_keyboard and i==0:data['reply_markup']={'remove_keyboard':True}
            if menu and i==0:data['reply_markup']={'keyboard':[['Problemy','Propozycje'],['/status','/pdf']],'resize_keyboard':True}
            result=self.api.call('sendMessage',data)
            if not isinstance(result,dict) or type(result.get('message_id'))is not int or result.get('chat',{}).get('id')!=self.allowed:raise APIError('SEND_NOT_VERIFIED')
            ids.append(result['message_id'])
        return ids
    def authorized(self,actor,chat):return type(actor)is int and actor==self.allowed and chat.get('id')==self.allowed and chat.get('type','private')=='private'
    def handle(self,update):
        if not isinstance(update,dict):return {'status':'IGNORED_INVALID'}
        if self.channel=='alerts':return {'status':'INFORMATION_CHANNEL_ONLY'}
        callback=update.get('callback_query')
        if isinstance(callback,dict):
            message=callback.get('message',{})
            if not isinstance(message,dict):return {'status':'IGNORED_INVALID'}
            chat=message.get('chat',{})
            if not isinstance(chat,dict) or not isinstance(callback.get('from'),dict):return {'status':'IGNORED_INVALID'}
            if not self.authorized(callback.get('from',{}).get('id'),chat):return {'status':'IGNORED_UNAUTHORIZED'}
            data=callback.get('data','');callback_id=callback.get('id')
            if not isinstance(data,str) or not isinstance(callback_id,str):return {'status':'IGNORED_INVALID'}
            try:self.api.call('answerCallbackQuery',{'callback_query_id':callback_id,'text':'Sprawdzam zapis decyzji…' if data.startswith(('wr:',)) else 'Stary przycisk. Użyj /help.'})
            except APIError:pass
            if not data.startswith(('wr:',)):
                self.send('To stary przycisk. Użyj „Propozycje” — nowa gotowa zmiana ma jeden przycisk „Zatwierdź i wykonaj”.',True);return {'status':'LEGACY_BUTTON_DISABLED'}
            minimal={'callback_query':{'id':callback_id,'from':{'id':self.allowed},'data':data,'message':{'message_id':message.get('message_id'),'chat':{'id':self.allowed}}}}
            try:
                result=self.rpc(minimal);decision=result.get('decision_status')
                if decision in ('PRODUCTION_QUEUED','PRODUCTION_CANCELLED'):
                    self.send('POTWIERDZENIE ZGODY PRODUKCYJNEJ\n\n'+result['status']+'\nKandydat: '+result['id']+'\nZlecenie: '+result['request_id']+('\nOkno do: '+stamp(result['window_end']) if result.get('window_end') else '')+'\nSzczegóły: /decyzja\nPanel: '+PANEL)
                    try:self.api.call('editMessageReplyMarkup',{'chat_id':self.allowed,'message_id':message.get('message_id'),'reply_markup':{'inline_keyboard':[]}})
                    except APIError:pass
                    return {'status':decision,'permanent_confirmation':True}
                if decision in ('APPROVED','REJECTED','DEFERRED'):
                    cid=result.get('id')
                    if not cid:
                        match=re.search(r'Wersja: ([a-z0-9][a-z0-9_-]{7,79})',message.get('text',''));cid=match[1] if match else 'zapisana propozycja'
                    text=('DECYZJA JEST JUŻ ZAPISANA' if result.get('already_recorded') else 'POTWIERDZENIE ZAPISANIA DECYZJI')+'\n\n'+label(decision)+'\nWersja: '+cid+'\nPotwierdzenie: '+stamp(dt.datetime.now(dt.timezone.utc).isoformat())+' (czas polski).'
                    if result.get('manifest_sha256'):text+='\nSHA-256: '+result['manifest_sha256']
                    text+='\n\n'+result['status']+'\nSzczegóły: /decyzja\nPanel: '+PANEL
                    if decision=='APPROVED':text+='\nUżyj /propozycje, aby zobaczyć gotowe zmiany.'
                    self.send(text)
                    try:self.api.call('editMessageReplyMarkup',{'chat_id':self.allowed,'message_id':message.get('message_id'),'reply_markup':{'inline_keyboard':[]}})
                    except APIError:pass
                    log('auditor_decision_confirmation',status=decision,already_recorded=bool(result.get('already_recorded')))
                    return {'status':decision,'permanent_confirmation':True}
                self.send('NIE UZYSKANO POTWIERDZENIA DECYZJI\n\n'+str(result.get('status','Błąd obsługi.'))+'\nSprawdź /decyzja lub panel: '+PANEL)
                return {'status':'DECISION_NOT_CONFIRMED'}
            except APIError:raise
            except (OSError,ValueError):
                self.send('Nie udało się uzyskać potwierdzenia zapisu. Nie oznacza to odrzucenia propozycji. Sprawdź /decyzja lub '+PANEL)
                return {'status':'DECISION_UNKNOWN'}
        message=update.get('message',{})
        if not isinstance(message,dict) or not isinstance(message.get('from'),dict) or not isinstance(message.get('chat'),dict):return {'status':'IGNORED_INVALID'}
        if not self.authorized(message.get('from',{}).get('id'),message.get('chat',{})):return {'status':'IGNORED_UNAUTHORIZED'}
        text=message.get('text','')
        if not isinstance(text,str):return {'status':'IGNORED_NON_TEXT'}
        command=text.strip().split(maxsplit=1)[0].split('@',1)[0].lower() if text.strip() else ''
        command={'problemy':'/problemy','propozycje':'/propozycje'}.get(text.strip().casefold(),command)
        if command in ('/start','/help','/pomoc','pomoc'):
            ids=self.send(HELP,menu=True);log('auditor_command',command='/help');return {'status':'HELP_SENT','message_ids':ids}
        if command in ('/problemy','/zadania','/raport'):
            try:reply=self.rpc({'query':'problems','channel':self.channel}).get('text','Brak odczytu problemów.')
            except (OSError,ValueError):reply='Odczyt problemów jest chwilowo niedostępny.'
        elif command in ('/propozycje','/produkcja','/odnow'):
            try:reply=self.rpc({'query':'review_offers','channel':self.channel}).get('status','Brak potwierdzenia.')
            except (OSError,ValueError):reply='Nie udało się sprawdzić gotowych zmian. Nie zapisano zgody.'
        elif command=='/decyzja':
            try:reply=format_decisions(self.rpc({'query':'decisions'}))
            except (OSError,ValueError):reply='Nie udało się teraz odczytać bazy decyzji. Spróbuj ponownie lub otwórz '+PANEL
        elif command=='/podatnosci':reply='Informacje o podatnościach i alerty bezpieczeństwa otrzymujesz u @ExampleApprovalBot. Tutaj są Problemy, gotowe Propozycje i wykonywanie rozwiązań.'
        elif command in ('/maszyna','/pdf'):
            query={'/maszyna':'machine_summary','/podatnosci':'vulnerability_summary','/pdf':'request_pdf','/odnow':'renew_proposal'}[command]
            try:
                result=self.rpc({'query':query});reply=result.get('text',result.get('status','Brak potwierdzenia.'))
            except (OSError,ValueError):reply='Odczyt niedostępny; spróbuj ponownie lub sprawdź panel.'
        elif command in ('/status','/historia'):
            try:reply=format_command(command,self.read_status())
            except (OSError,ValueError,KeyError):reply='Bieżący odczyt panelu jest chwilowo niedostępny. Spróbuj ponownie lub otwórz '+PANEL
        else:
            self.send('Ten bot obsługuje teraz wyłącznie Wazuh Auditor. Dostępne komendy znajdziesz pod /help.',True);return {'status':'UNKNOWN_COMMAND'}
        ids=self.send(reply);log('auditor_command',command=command);return {'status':'COMMAND_SENT','message_ids':ids}

def save_offset(path,value):
    fd,temp=tempfile.mkstemp(dir=path.parent,prefix='.offset-')
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as stream:json.dump({'offset':value},stream);stream.flush();os.fsync(stream.fileno())
        os.replace(temp,path)
        descriptor=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
    finally:Path(temp).unlink(missing_ok=True)

class OffsetWriter:
    """One durable writer and one coalesced pending value; never block Telegram on fsync."""
    def __init__(self,path,saver=save_offset):
        self.path=path;self.saver=saver;self.condition=threading.Condition();self.pending=None;self.stopping=False
        self.thread=threading.Thread(target=self.work,name='auditor-offset-writer',daemon=True);self.thread.start()
    def submit(self,value):
        with self.condition:
            self.pending=value if self.pending is None else max(self.pending,value)
            self.condition.notify()
    def work(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda:self.pending is not None or self.stopping)
                if self.pending is None and self.stopping:return
                value=self.pending;self.pending=None
            try:self.saver(self.path,value)
            except OSError as error:
                log('auditor_offset_write_failed',error_type=type(error).__name__)
                with self.condition:self.pending=value if self.pending is None else max(self.pending,value)
                time.sleep(3)
    def close(self,timeout=1):
        with self.condition:self.stopping=True;self.condition.notify()
        self.thread.join(timeout)

def run(token,allowed_id,state_dir,channel='technical'):
    state_dir=Path(state_dir)
    if any(p.is_symlink() for p in [state_dir,*state_dir.parents]):raise ValueError('UNSAFE_STATE_PATH')
    state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(state_dir/'poller.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=state_dir/'offset.json';offset=0
        if state.exists():
            if state.is_symlink() or state.stat().st_size>16384:raise ValueError('INVALID_OFFSET_FILE')
            offset=json.loads(state.read_text()).get('offset',0)
            if type(offset)is not int or offset<0:raise ValueError('INVALID_OFFSET')
        writer=OffsetWriter(state);bot=Bot(token,allowed_id,channel=channel);bot.api.call('setMyCommands',{'commands':[] if channel=='alerts' else [{'command':k,'description':v} for k,v in COMMANDS]});log('auditor_poller_started')
        while True:
            try:
                updates=bot.api.call('getUpdates',{'offset':offset,'timeout':25,'limit':20,'allowed_updates':['message','callback_query']})
                if not isinstance(updates,list):raise ValueError('INVALID_UPDATES')
                for update in updates:
                    uid=update.get('update_id')
                    if type(uid)is not int or uid<offset:continue
                    bot.handle(update);offset=uid+1;writer.submit(offset)
            except Exception as error:
                log('auditor_poller_error',error_type=type(error).__name__);time.sleep(3)


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--channel',choices=['technical','alerts'],default='technical');args=parser.parse_args()
    credentials=gateway({'query':'technical_credentials','channel':args.channel})
    if not credentials.get('token'):raise RuntimeError('TECHNICAL_CREDENTIALS_UNAVAILABLE')
    run(credentials['token'],credentials['chat_id'],Path('/home/auditor-bot/wazuh_telegram_bot/auditor-state') if args.channel=='technical' else Path('/var/lib/wazuh-auditor-alert-bot'),channel=args.channel)
