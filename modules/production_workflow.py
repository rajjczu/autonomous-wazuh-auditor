"""Separate, explicit Telegram production consent and a one-shot durable dispatcher."""
import argparse,datetime as dt,json,os,secrets,sqlite3,time,uuid
from pathlib import Path
from zoneinfo import ZoneInfo
import approval_engine as approvals
from auditor_common import BASE,atomic,canonical,ident,locked,manifest_hash,now,read_json,safe_dir,sha

CONFIG=Path('/etc/wazuh-auditor/production-workflow.json')
RUNTIME=Path('/run/wazuh-auditor/releases')
ACTIVE=('SENDING','SEND_UNCERTAIN','PENDING','QUEUED','RUNNING','APPLYING')
SCHEMA='''CREATE TABLE IF NOT EXISTS production_requests (
 id TEXT UNIQUE NOT NULL, nonce TEXT PRIMARY KEY, candidate_id TEXT NOT NULL,
 manifest_sha256 TEXT NOT NULL, report_sha256 TEXT NOT NULL, proposal_nonce TEXT NOT NULL,
 status TEXT NOT NULL, chat_id INTEGER NOT NULL, message_id INTEGER,
 requested REAL NOT NULL, expires REAL NOT NULL, actor INTEGER, decided REAL,
 window_start REAL, window_end REAL, updated REAL NOT NULL, finished REAL,
 error_code TEXT, deployment_id TEXT, notification_status TEXT);
 CREATE UNIQUE INDEX IF NOT EXISTS one_active_production_request ON production_requests(candidate_id,manifest_sha256,report_sha256)
 WHERE status IN ('SENDING','SEND_UNCERTAIN','PENDING','QUEUED','RUNNING','APPLYING');'''

def connect(base=BASE):
    db=approvals.connect(base);db.executescript(SCHEMA);return db

def enabled(base=BASE):
    return base!=BASE or (CONFIG.is_file() and read_json(CONFIG,16384).get('enabled') is True)

def eligible(cid,base,configured,db=None):
    folder,manifest,report=approvals.checked_candidate(base,cid)
    mh=manifest_hash(manifest);rh=sha(canonical(report))
    own=db is None
    db=connect(base) if own else db
    try:
        row=db.execute("SELECT * FROM approvals WHERE candidate_id=? AND manifest_sha256=? AND report_sha256=? AND status='APPROVED' AND expires>? AND consumed IS NULL ORDER BY decision_time DESC LIMIT 1",(cid,mh,rh,time.time())).fetchone()
        if not row or row['actor'] not in configured['approver_ids'] or row['chat_id']!=configured['chat_id']:raise ValueError('PROPOSAL_APPROVAL_REQUIRED')
        return manifest,report,dict(row)
    finally:
        if own:db.close()

def view(base=BASE):
    path=base/'database/approvals.db';rows=[]
    if path.is_symlink():raise ValueError('UNSAFE_APPROVAL_DATABASE')
    if path.exists():
        with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2) as db:
            db.row_factory=sqlite3.Row
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='production_requests'").fetchone():
                rows=db.execute('SELECT id,candidate_id,status,requested,expires,decided,window_start,window_end,finished,error_code,deployment_id,notification_status FROM production_requests ORDER BY updated DESC LIMIT 10').fetchall()
    report_path=base/'reports/production-workflow-preflight-latest.json'
    preflight=read_json(report_path,32768) if report_path.exists() else {}
    return {'status':'PRODUCTION_REQUESTS','time':now(),'enabled':enabled(base),'requests':[dict(row) for row in rows],
            'readiness':preflight.get('readiness','UNKNOWN'),'readiness_time':preflight.get('time'),'mitre_blocker':preflight.get('mitre_blocker',False)}

def offer(cid,base=BASE,configured=None,send=approvals.telegram):
    if not enabled(base):raise ValueError('PRODUCTION_WORKFLOW_DISABLED')
    configured=configured or approvals.policy()
    with connect(base) as db:
        if db.execute("SELECT 1 FROM production_requests WHERE status='RECOVERY_REQUIRED' LIMIT 1").fetchone():raise ValueError('MANUAL_RECOVERY_REQUIRED')
        manifest,report,proposal=eligible(cid,base,configured,db=db)
        mh=manifest_hash(manifest);rh=sha(canonical(report));current=time.time()
        # Expired offers cannot shadow a fresh request, but queued/running work is never replaced.
        with db:db.execute("UPDATE production_requests SET status='EXPIRED',updated=? WHERE candidate_id=? AND status='PENDING' AND expires<=?",(current,cid,current))
        with db:db.execute("UPDATE production_requests SET status='SUPERSEDED',updated=? WHERE candidate_id=? AND status='PENDING' AND (manifest_sha256!=? OR report_sha256!=? OR proposal_nonce!=?)",(current,cid,mh,rh,proposal['nonce']))
        row=db.execute("SELECT id,status,message_id FROM production_requests WHERE candidate_id=? AND status IN ('SENDING','SEND_UNCERTAIN','PENDING','QUEUED','RUNNING','APPLYING') ORDER BY updated DESC LIMIT 1",(cid,)).fetchone()
        if row:return {'status':'PRODUCTION_'+row['status'],'request_id':row['id'],'already_offered':True,'message_recorded':row['message_id'] is not None}
        rid='production-'+uuid.uuid4().hex;nonce=secrets.token_hex(12);expires=min(current+600,proposal['expires'])
        with db:
            db.execute('INSERT INTO production_requests(id,nonce,candidate_id,manifest_sha256,report_sha256,proposal_nonce,status,chat_id,requested,expires,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(rid,nonce,cid,mh,rh,proposal['nonce'],'SENDING',configured['chat_id'],current,expires,current))
        paths='\n'.join('• '+row['path'] for row in manifest['changes'])
        text=('WAZUH — ZGODA NA WYKONANIE W PRODUKCJI\n\nTo drugi etap. Kliknięcie poniżej URUCHOMI kontrolowany proces wdrożenia.\n\n'
              'Zakres zmiany:\n'+paths+'\n\nZatwierdzasz zastosowanie tej wersji, restart Wazuh Manager oraz odtworzenie plików i restart w razie błędu. Dotyczy także pierwszego wdrożenia produkcyjnego.\n\n'
              'Start nastąpi automatycznie po sprawdzeniu testów, hashy, stanu usług i zasobów. Niespełnione warunki zatrzymają zlecenie; nie będą omijane. Zgoda na wykonanie obowiązuje maksymalnie 30 minut od kliknięcia.\n\n'
              f'Kandydat: {cid}\nSHA-256: {mh}\nRaport testu SHA-256: {rh}\nPrzycisk ważny do: '+dt.datetime.fromtimestamp(expires,ZoneInfo('Europe/Warsaw')).strftime('%d.%m %H:%M:%S')+'\nPanel: http://192.0.2.15:8788/')
        readiness_path=base/'reports/production-workflow-preflight-latest.json'
        if readiness_path.exists():
            readiness=read_json(readiness_path,32768)
            if readiness.get('readiness')=='BLOCKED':
                issue='Manager zgłasza błędy odczytu technik MITRE.' if readiness.get('mitre_blocker') else 'Testy produkcyjne nie potwierdziły gotowości.'
                text+='\n\nUWAGA — OSTATNIA KONTROLA PRODUKCJI\n'+issue+' Wykonanie jest obecnie zablokowane. Kliknięcie zapisze próbę wykonania, ale nie omija tych kontroli. Audytor powtórzy sprawdzenie i poda wynik; przy utrzymaniu problemu nie zmieni plików.'
        try:
            # Show no actionable buttons until message binding is durably committed.
            sent=send('sendMessage',{'chat_id':configured['chat_id'],'text':text,'disable_web_page_preview':True})
            message_id=sent['message_id']
            if type(message_id)is not int or sent.get('chat',{}).get('id')!=configured['chat_id']:raise ValueError('TELEGRAM_RESPONSE')
            with db:db.execute("UPDATE production_requests SET status='PENDING',message_id=?,updated=? WHERE id=?",(message_id,time.time(),rid))
            buttons={'inline_keyboard':[[{'text':'Uruchom na produkcji · do 30 min','callback_data':'wd:y:'+nonce}],[{'text':'Anuluj wdrożenie','callback_data':'wd:n:'+nonce}]]}
            send('editMessageReplyMarkup',{'chat_id':configured['chat_id'],'message_id':message_id,'reply_markup':buttons})
        except Exception:
            with db:db.execute("UPDATE production_requests SET status='SEND_UNCERTAIN',updated=? WHERE id=? AND status IN ('SENDING','PENDING')",(time.time(),rid))
            raise
        with db:db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),cid,'PRODUCTION_OFFERED',rid))
    return {'status':'PRODUCTION_PENDING','request_id':rid,'message_id':message_id,'expires':expires}

def handle_update(update,base=BASE,configured=None):
    if not enabled(base):raise ValueError('PRODUCTION_WORKFLOW_DISABLED')
    configured=configured or approvals.policy();cb=update.get('callback_query',{})
    if not isinstance(cb,dict) or not isinstance(cb.get('data'),str) or not isinstance(cb.get('message'),dict):raise ValueError('INVALID_CALLBACK')
    parts=cb['data'].split(':');msg=cb['message']
    if len(parts)!=3 or parts[0]!='wd' or parts[1] not in ('y','n') or len(parts[2])!=24:raise ValueError('INVALID_CALLBACK')
    actor=cb.get('from',{}).get('id')
    if type(actor)is not int or actor not in configured['approver_ids'] or msg.get('chat',{}).get('id')!=configured['chat_id']:raise ValueError('UNAUTHORIZED_APPROVER')
    callback_id=cb.get('id')
    if not isinstance(callback_id,str) or not 1<=len(callback_id)<=128:raise ValueError('CALLBACK_ID')
    with connect(base) as db:
        db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT * FROM production_requests WHERE nonce=?',(parts[2],)).fetchone()
        if not row or row['message_id']!=msg.get('message_id') or row['chat_id']!=configured['chat_id']:raise ValueError('UNBOUND_MESSAGE')
        if row['status']!='PENDING':raise ValueError('PRODUCTION_ALREADY_DECIDED')
        if row['expires']<=time.time():raise ValueError('APPROVAL_EXPIRED')
        if parts[1]=='n':status='CANCELLED';end=None
        else:
            manifest,report,proposal=eligible(row['candidate_id'],base,configured,db=db)
            if manifest_hash(manifest)!=row['manifest_sha256'] or sha(canonical(report))!=row['report_sha256'] or proposal['nonce']!=row['proposal_nonce'] or proposal['actor']!=actor:raise ValueError('PRODUCTION_VERSION_CHANGED')
            status='QUEUED';end=min(time.time()+1800,proposal['expires'])
            if end-time.time()<30:raise ValueError('APPROVAL_EXPIRED')
        db.execute('INSERT INTO updates VALUES(?,?)',(callback_id,time.time()))
        db.execute('UPDATE production_requests SET status=?,actor=?,decided=?,window_start=?,window_end=?,updated=? WHERE id=?',(status,actor,time.time(),time.time() if end else None,end,time.time(),row['id']))
        db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),row['candidate_id'],'PRODUCTION_'+status,row['id']))
        db.commit()
        return {'status':'PRODUCTION_'+status,'request_id':row['id'],'id':row['candidate_id'],'manifest_sha256':row['manifest_sha256'],'window_end':end}

def validate_binding(release,base=BASE):
    with connect(base) as db:
        row=db.execute('SELECT * FROM production_requests WHERE id=?',(ident(release['production_request_id']),)).fetchone()
        if not row or row['status']!='RUNNING' or row['actor'] is None or not row['window_start']<=time.time()<row['window_end']:raise ValueError('PRODUCTION_CONSENT_NOT_ACTIVE')
        for field in ('candidate_id','manifest_sha256','report_sha256','proposal_nonce'):
            if row[field]!=release.get(field):raise ValueError('PRODUCTION_CONSENT_VERSION_MISMATCH')
        if abs(dt.datetime.fromisoformat(release['window_start']).timestamp()-row['window_start'])>0.000001 or abs(dt.datetime.fromisoformat(release['window_end']).timestamp()-row['window_end'])>0.000001:raise ValueError('PRODUCTION_WINDOW_MISMATCH')
        return dict(row)

def error_code(error):
    import re
    text=str(error)
    return text if isinstance(error,(ValueError,RuntimeError)) and re.fullmatch('[A-Z0-9_]{3,100}',text) else type(error).__name__

def reason(code):
    return {'RESOURCES_OUTSIDE_WINDOW_POLICY':'Dysk jest przeciążony lub zostało zbyt mało wolnej pamięci. Potrzebna nowa zgoda po poprawie zasobów.',
            'CONFIGURATION_INVALID_OR_WARNING':'Kontrola konfiguracji Wazuh wykryła błąd lub ostrzeżenie.',
            'POST_RESTART_DETECTION_CHECKS_FAILED':'Testy detekcji nie potwierdziły gotowości Wazuh. Wynik operacji jest podany wyżej; sprawdź lokalny raport gotowości.',
            'PRODUCTION_CONFIGURATION_CHANGED_RETEST_REQUIRED':'Konfiguracja produkcyjna zmieniła się od testów; potrzebne nowe testy i zgody.',
            'CONFIGURATION_CHANGED_SINCE_TEST':'Konfiguracja produkcyjna zmieniła się od testów.',
            'TESTS_EXPIRED':'Testy straciły ważność; wymagany nowy test i ponowna zgoda.',
            'PRODUCTION_VERSION_CHANGED':'Wersja kandydata lub testów zmieniła się; potrzebna nowa zgoda.',
            'OUTSIDE_DEPLOYMENT_WINDOW':'Minęło okno zatwierdzonego wykonania.',
            'INTERRUPTED_WORKER':'Proces wykonawczy został przerwany; stan wymaga sprawdzenia przez operatora.'}.get(code,'Szczegóły techniczne są w lokalnym raporcie.')

def finish(db,row,status,code=None,deployment_id=None):
    with db:
        db.execute('UPDATE production_requests SET status=?,error_code=?,deployment_id=?,finished=?,updated=? WHERE id=?',(status,code,deployment_id,time.time(),time.time(),row['id']))
        db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),row['candidate_id'],'PRODUCTION_'+status,row['id']+(':'+code if code else '')))

def notify(row,status,code,base,send):
    with connect(base) as db:
        value=db.execute('SELECT notification_status FROM production_requests WHERE id=?',(row['id'],)).fetchone()[0]
        if value in ('SENDING','SENT','SEND_UNCERTAIN'):return
        with db:db.execute("UPDATE production_requests SET notification_status='SENDING' WHERE id=?",(row['id'],))
        text={'DEPLOYED':'WDROŻENIE ZAKOŃCZONE — pliki zastosowane, restart i kontrole potwierdzone.',
              'ROLLED_BACK':'WDROŻENIE COFNIĘTE — wystąpił błąd; przywrócono poprzedni stan.',
              'BLOCKED':'WDROŻENIE ZATRZYMANE — warunki wykonania nie zostały spełnione.',
              'EXPIRED':'WDROŻENIE NIE WYSTARTOWAŁO — okno zgody wygasło.',
              'RECOVERY_REQUIRED':'WDROŻENIE WYMAGA SPRAWDZENIA — przerwana lub niepotwierdzona operacja. Dalsze próby zablokowane.'}[status]
        try:
            send('sendMessage',{'chat_id':row['chat_id'],'text':'WAZUH — WYNIK WDROŻENIA\n\n'+text+'\nKandydat: '+row['candidate_id']+'\nZlecenie: '+row['id']+('\nPowód: '+reason(code)+'\nKod: '+code if code else '')+'\nPodgląd: http://192.0.2.15:8788/','disable_web_page_preview':True})
            state='SENT'
        except Exception:state='SEND_UNCERTAIN'
        with db:db.execute('UPDATE production_requests SET notification_status=? WHERE id=?',(state,row['id']))

def run_once(base=BASE,deployer=None,send=approvals.telegram,runtime=None):
    if not enabled(base):return {'status':'DISABLED'}
    runtime=Path(runtime) if runtime is not None else RUNTIME
    with locked(base/'database/production-worker.lock'):
        with connect(base) as db:
            # Resume a result whose transaction committed before a worker crash.
            # A reserved/uncertain send is never retried automatically.
            unsent=db.execute("SELECT * FROM production_requests WHERE status IN ('DEPLOYED','ROLLED_BACK','BLOCKED','EXPIRED','RECOVERY_REQUIRED') AND notification_status IS NULL ORDER BY updated LIMIT 10").fetchall()
            for item in unsent:notify(dict(item),item['status'],item['error_code'],base,send)
            interrupted=db.execute("SELECT * FROM production_requests WHERE status IN ('RUNNING','APPLYING') ORDER BY decided LIMIT 10").fetchall()
            for item in interrupted:
                # No blind retry after a process loss. Reconciliation never restarts production.
                finish(db,item,'RECOVERY_REQUIRED','INTERRUPTED_WORKER')
                notify(dict(item),'RECOVERY_REQUIRED','INTERRUPTED_WORKER',base,send)
            if db.execute("SELECT 1 FROM production_requests WHERE status='RECOVERY_REQUIRED' LIMIT 1").fetchone():return {'status':'RECOVERY_REQUIRED'}
            row=db.execute("SELECT * FROM production_requests WHERE status='QUEUED' ORDER BY decided LIMIT 1").fetchone()
            if row is None:return {'status':'IDLE'}
            row=dict(row)
            if row['window_end']<=time.time():
                finish(db,row,'EXPIRED','OUTSIDE_DEPLOYMENT_WINDOW');notify(row,'EXPIRED','OUTSIDE_DEPLOYMENT_WINDOW',base,send);return {'status':'EXPIRED','request_id':row['id']}
            with db:db.execute("UPDATE production_requests SET status='RUNNING',updated=? WHERE id=? AND status='QUEUED'",(time.time(),row['id']))
        status='BLOCKED';code=None;job=None;release_path=None
        try:
            release_path=safe_dir(runtime)/(row['id']+'.json')
            if base==BASE and runtime.stat().st_uid!=0:raise ValueError('INSECURE_RELEASE_DIRECTORY')
            configured=approvals.policy() if base==BASE else {'chat_id':row['chat_id'],'approver_ids':[row['actor']]}
            manifest,report,proposal=eligible(row['candidate_id'],base,configured)
            if manifest_hash(manifest)!=row['manifest_sha256'] or sha(canonical(report))!=row['report_sha256'] or proposal['nonce']!=row['proposal_nonce'] or proposal['actor']!=row['actor']:raise ValueError('PRODUCTION_VERSION_CHANGED')
            release={key:row[key] for key in ('candidate_id','manifest_sha256','report_sha256','proposal_nonce')}
            release.update(production_request_id=row['id'],allow_first_production_deployment=True,allow_manager_restart=True,allow_rollback=True,window_start=dt.datetime.fromtimestamp(row['window_start'],dt.timezone.utc).isoformat(),window_end=dt.datetime.fromtimestamp(row['window_end'],dt.timezone.utc).isoformat())
            validate_binding(release,base);atomic(release_path,release)
            if deployer is None:
                from deployment_engine import deploy
                deployer=deploy
            result=deployer(row['candidate_id'],base,release_path=release_path)
            with connect(base) as db:
                proof=db.execute('SELECT status FROM production_requests WHERE id=?',(row['id'],)).fetchone()
                if proof['status']!='APPLYING':raise RuntimeError('DEPLOYMENT_CONSUMPTION_NOT_PROVEN')
            status='DEPLOYED' if result.get('phase')=='DEPLOYED' else 'RECOVERY_REQUIRED'
            if status=='RECOVERY_REQUIRED':code='UNCONFIRMED_DEPLOYMENT_RESULT'
            job=result.get('deployment_id')
        except Exception as error:
            code=error_code(error)
            with connect(base) as db:phase=db.execute('SELECT status FROM production_requests WHERE id=?',(row['id'],)).fetchone()[0]
            if isinstance(error,BlockingIOError) and phase=='RUNNING':
                # Busy lab/deployment lock precedes consumption and all production writes.
                # Keep the original consent window; try again on the next timer tick.
                with connect(base) as db:
                    with db:db.execute("UPDATE production_requests SET status='QUEUED',error_code='WAITING_FOR_OPERATION_LOCK',updated=? WHERE id=?",(time.time(),row['id']))
                return {'status':'QUEUED','request_id':row['id'],'reason':'WAITING_FOR_OPERATION_LOCK'}
            if code=='DEPLOYMENT_CONSUMPTION_NOT_PROVEN':status='RECOVERY_REQUIRED'
            if phase=='APPLYING':
                journals=[]
                try:
                    for path in list((base/'database/deployments').glob('*.json'))[:100]:
                        data=read_json(path)
                        if data.get('production_request_id')==row['id']:journals.append(data)
                    status='ROLLED_BACK' if len(journals)==1 and journals[0].get('phase')=='ROLLED_BACK' else 'RECOVERY_REQUIRED'
                except (OSError,ValueError):status='RECOVERY_REQUIRED'
        finally:
            if release_path is not None:release_path.unlink(missing_ok=True)
        with connect(base) as db:finish(db,row,status,code,job)
        notify(row,status,code,base,send)
        report={'time':now(),'status':status,'request_id':row['id'],'candidate_id':row['candidate_id'],'error_code':code,'deployment_id':job}
        atomic(base/'reports/production-workflow-latest.json',report)
        return report

def offer_latest(base=BASE,configured=None,send=approvals.telegram):
    configured=configured or approvals.policy()
    readiness_path=base/'reports/production-workflow-preflight-latest.json'
    health_path=base/'reports/health-intelligence-latest.json'
    readiness=read_json(readiness_path,32768) if readiness_path.exists() else {}
    health=read_json(health_path) if health_path.exists() else {}
    mitre=health.get('checks',{}).get('mitre',{})
    if readiness.get('readiness')=='BLOCKED' or mitre.get('detail',{}).get('warnings',0)>0:
        reason='Manager zgłasza błędy odczytu technik MITRE; kontrola bezpieczeństwa zatrzymuje zmianę.' if readiness.get('mitre_blocker') or mitre.get('detail',{}).get('warnings',0)>0 else 'Ostatnia kontrola nie potwierdziła gotowości produkcji.'
        return {'status':'NIE MOGĘ TERAZ WYKONAĆ ZMIANY.\n'+reason+'\nNie wysłałem kolejnego przycisku zgody. Duplikaty nadal istnieją; wcześniejsza akceptacja jest zapisana, lecz nie oznacza wdrożenia. Najpierw potrzebna naprawa przyczyny i ponowny test gotowości.','readiness':'BLOCKED','reason_code':'KNOWN_PRODUCTION_BLOCKER','already_offered':False}

    with connect(base) as db:
        rows=db.execute("SELECT candidate_id FROM approvals WHERE status='APPROVED' AND consumed IS NULL AND expires>? AND chat_id=? ORDER BY decision_time DESC LIMIT 10",(time.time(),configured['chat_id'])).fetchall()
    if not rows:raise ValueError('PROPOSAL_APPROVAL_REQUIRED')
    return offer(rows[0]['candidate_id'],base,configured,send)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['worker','status']);args=parser.parse_args()
    print(json.dumps(run_once() if args.mode=='worker' else view(),ensure_ascii=False))

if __name__=='__main__':main()
