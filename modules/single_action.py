"""One visible consent, bound to a tested change and an automatic execution window.

No approval is created by a scheduled scan. Only an authenticated explicit review
request prepares a button. One human callback records both version and execution
consent atomically; the existing dispatcher retains all production safety gates.
"""
import datetime as dt,json,secrets,time,uuid
from zoneinfo import ZoneInfo
from auditor_common import BASE,canonical,manifest_hash,now,read_json,sha
import approval_engine as approvals
import production_workflow as flow

ZONE=ZoneInfo('Europe/Warsaw')

def blocker(base=BASE):
    if not flow.enabled(base):return 'Wykonywanie zmian jest wyłączone.'
    path=base/'reports/production-workflow-preflight-latest.json'
    preflight=read_json(path,32768) if path.exists() else {}
    if preflight.get('readiness')=='BLOCKED':
        labels={'configuration':'walidacja konfiguracji','detection':'testy detekcji','mitre_runtime':'odczyt MITRE','resources':'zasoby poza warunkami wdrożenia','services':'stan usług'}
        failed=[labels.get(k,k) for k,v in preflight.get('checks',{}).items() if v.get('status')=='FAIL']
        sample=preflight.get('checks',{}).get('resources',{}).get('result',{})
        detail=(f" Iowait: {sample.get('iowait_percent')}% (limit 30%); dostępny RAM: {sample.get('memory_available_percent')}% (minimum 10%)." if sample else '')
        return 'Wykonanie zablokowane: '+(', '.join(failed) if failed else 'odczyt MITRE' if preflight.get('mitre_blocker') else 'niezaliczona kontrola gotowości')+'.'+detail+' Kontrola zostanie powtórzona automatycznie.'
    if base==BASE and preflight.get('readiness')!='READY':return 'Brak potwierdzonej gotowości produkcji; czekam na pełną kontrolę.'
    if base==BASE and preflight.get('readiness')=='READY':
        try:
            age=time.time()-dt.datetime.fromisoformat(preflight['time']).timestamp()
            if not 0<=age<=900:return 'Kontrola gotowości straciła aktualność; czekam na nowy test.'
        except (KeyError,ValueError,TypeError):return 'Brak ważnej daty kontroli gotowości.'
    path=base/'reports/health-intelligence-latest.json'
    health=read_json(path) if path.exists() else {}
    warning_detail=health.get('checks',{}).get('mitre',{}).get('detail',{})
    if isinstance(warning_detail,dict) and warning_detail.get('warnings',0):
        try:newer=dt.datetime.fromisoformat(health['time'])>=dt.datetime.fromisoformat(preflight['time'])
        except (KeyError,ValueError,TypeError):newer=True
        if newer:return 'Manager nadal zgłasza błędy odczytu MITRE; potrzebna diagnostyka i poprawny test gotowości.'
    with flow.connect(base) as db:
        if db.execute("SELECT 1 FROM production_requests WHERE status='RECOVERY_REQUIRED' LIMIT 1").fetchone():return 'Niedokończone wdrożenie wymaga odtworzenia/sprawdzenia.'
    return None

def connect(base=BASE):
    db=flow.connect(base)
    db.execute('CREATE TABLE IF NOT EXISTS direct_reviews(request_id TEXT PRIMARY KEY,created REAL NOT NULL)')
    db.commit();return db

def ready(base=BASE,reasons=None):
    if blocker(base):return []
    rows=[]
    for folder in sorted((base/'proposals/candidates').glob('*'))[:100]:
        try:
            state=read_json(folder/'state.json')
            if state.get('status')!='TESTED_PENDING_HUMAN_REVIEW':continue
            _,manifest,report=approvals.checked_candidate(base,folder.name)
            if manifest.get('template')=='remove-identical-sysmon-v1':
                from adaptive_agent import enabled as adaptive_enabled
                if adaptive_enabled(base):continue
            # This execution engine supports tested XML rules/decoder changes.
            if not manifest.get('changes') or manifest.get('type') not in ('decoder','rule'):continue
            rows.append((folder.name,manifest,report))
        except (OSError,ValueError,KeyError):
            if reasons is not None:reasons.append('Testy lub dowody przygotowanej zmiany wymagają odświeżenia.')
            continue
        except RuntimeError as error:
            if str(error)!='PRODUCTION_BASELINE_CHANGED':raise
            if reasons is not None:reasons.append('Stan bazowy Wazuh zmienił się od testu; potrzebny ponowny test zmiany w sandboxie.')
            continue
    return rows[:5]

def description(cid,manifest,report,expires):
    decoder=manifest.get('template')=='remove-identical-sysmon-v1'
    count=manifest.get('dependency_analysis',{}).get('definitions_removed','wskazane')
    paths='\n'.join('• '+c['path'] for c in manifest['changes'])
    tests=report.get('steps',{}).get('candidate_cases',{}).get('count','według raportu')
    return ('PROPOZYCJA GOTOWA DO WYKONANIA\n\nPROBLEM\n'+(f'{count} identycznych definicji dekoderów występuje w dwóch plikach.' if decoder else str(manifest.get('problem','Przetestowana zmiana reguł/dekoderów opisana w manifeście.'))[:350])+
      '\n\nWPŁYW PROBLEMU\n'+('Utrudnione utrzymanie. Nie wykazano podwójnych alertów ani zysku wydajności.' if decoder else str(manifest.get('expected_benefit','Zakres wpływu ograniczony do wskazanych reguł/dekoderów; oceń wyniki testów i diff.'))[:350])+
      '\n\nROZWIĄZANIE\n'+('Usunięcie wyłącznie identycznej zbędnej kopii, z zachowaniem drugiej i pozostałych dekoderów.' if decoder else str(manifest.get('reason','Zastosowanie przetestowanej wersji XML.'))[:600])+
      '\nPliki:\n'+paths+f'\n\nTESTY\nPrzypadki: {tests}; regresje i porównanie przed/po według raportu; odtworzenie sandboxa: '+('potwierdzone.' if report.get('rollback_verified') else 'NIEPOTWIERDZONE.')+
      '\n\nWPŁYW ZMIANY I RYZYKO\nKopia plików, zastosowanie dokładnie tej wersji, restart Wazuh Manager (krótka przerwa przetwarzania), kontrola działania. Przy błędzie automatyczne przywrócenie plików i restart. Próbki nie obejmują wszystkich przyszłych zdarzeń.'+
      '\n\nCO ZROBI PRZYCISK\n„Zatwierdź i wykonaj” jest zgodą na tę wersję, zmianę wskazanych plików, restart managera i rollback. Agent sam uruchomi wykonanie w ciągu 30 minut od kliknięcia i wyśle wynik. Nie ma drugiej zgody ani dodatkowego /produkcja. Ostatnia kontrola tuż przed zapisem może zatrzymać wykonanie, jeżeli stan się zmieni.'+
      '\n\nWersja: '+cid+'\nSHA-256: '+manifest_hash(manifest)+'\nRaport SHA-256: '+sha(canonical(report))+'\nPrzycisk ważny do '+dt.datetime.fromtimestamp(expires,ZONE).strftime('%d.%m %H:%M:%S')+'.')

def offer(cid,base=BASE,configured=None,send=approvals.telegram):
    configured=configured or approvals.policy()
    reason=blocker(base)
    if reason:return {'status':'NOT_EXECUTABLE','reason':reason}
    _,manifest,report=approvals.checked_candidate(base,cid)
    if not report.get('rollback_verified'):raise ValueError('ROLLBACK_NOT_VERIFIED')
    mh=manifest_hash(manifest);rh=sha(canonical(report));current=time.time();expires=current+600
    with connect(base) as db:
        db.execute('BEGIN IMMEDIATE')
        # Expire stale buttons, never stop a running/queued release or extend an old window.
        db.execute("UPDATE production_requests SET status='EXPIRED',updated=? WHERE expires<=? AND status IN ('PENDING','SENDING','SEND_UNCERTAIN')",(current,current))
        row=db.execute("SELECT id,status FROM production_requests WHERE candidate_id=? AND status IN ('PENDING','SENDING','SEND_UNCERTAIN','QUEUED','RUNNING','APPLYING') ORDER BY updated DESC LIMIT 1",(cid,)).fetchone()
        if row:db.commit();return {'status':'ALREADY_ACTIVE','request_id':row['id'],'execution_status':row['status']}
        rid='production-'+uuid.uuid4().hex;nonce=secrets.token_hex(12);proposal_nonce=secrets.token_hex(12)
        db.execute('INSERT INTO approvals(nonce,candidate_id,manifest_sha256,report_sha256,expires,status,chat_id,updated) VALUES(?,?,?,?,?,?,?,?)',(proposal_nonce,cid,mh,rh,expires,'SENDING',configured['chat_id'],current))
        db.execute('INSERT INTO production_requests(id,nonce,candidate_id,manifest_sha256,report_sha256,proposal_nonce,status,chat_id,requested,expires,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(rid,nonce,cid,mh,rh,proposal_nonce,'SENDING',configured['chat_id'],current,expires,current))
        db.execute('INSERT INTO direct_reviews VALUES(?,?)',(rid,current));db.commit()
        try:
            result=send('sendMessage',{'chat_id':configured['chat_id'],'text':description(cid,manifest,report,expires),'disable_web_page_preview':True})
            if type(result.get('message_id'))is not int or result.get('chat',{}).get('id')!=configured['chat_id']:raise ValueError('TELEGRAM_RESPONSE')
            message_id=result['message_id']
            with db:
                db.execute("UPDATE production_requests SET status='PENDING',message_id=?,updated=? WHERE id=?",(message_id,time.time(),rid))
                db.execute("UPDATE approvals SET status='PENDING',message_id=?,updated=? WHERE nonce=?",(message_id,time.time(),proposal_nonce))
            # Only expose actionable buttons after both durable bindings are committed.
            send('editMessageReplyMarkup',{'chat_id':configured['chat_id'],'message_id':message_id,'reply_markup':{'inline_keyboard':[[{'text':'Zatwierdź i wykonaj','callback_data':'wr:y:'+nonce}],[{'text':'Odrzuć','callback_data':'wr:n:'+nonce}]]}})
        except Exception:
            with db:
                db.execute("UPDATE production_requests SET status='SEND_UNCERTAIN',updated=? WHERE id=?",(time.time(),rid))
                db.execute("UPDATE approvals SET status='SEND_UNCERTAIN',updated=? WHERE nonce=?",(time.time(),proposal_nonce))
            raise
    return {'status':'REVIEW_SENT','id':cid,'request_id':rid}

def handle_update(update,base=BASE,configured=None):
    configured=configured or approvals.policy();cb=update.get('callback_query',{});parts=cb.get('data','').split(':')
    if len(parts)!=3 or parts[0]!='wr' or parts[1] not in ('y','n') or len(parts[2])!=24:raise ValueError('INVALID_CALLBACK')
    actor=cb.get('from',{}).get('id');msg=cb.get('message',{})
    if type(actor)is not int or actor not in configured['approver_ids'] or msg.get('chat',{}).get('id')!=configured['chat_id']:raise ValueError('UNAUTHORIZED_APPROVER')
    callback_id=cb.get('id')
    if not isinstance(callback_id,str) or not 1<=len(callback_id)<=128:raise ValueError('CALLBACK_ID')
    with connect(base) as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT p.* FROM production_requests p JOIN direct_reviews d ON d.request_id=p.id WHERE p.nonce=?',(parts[2],)).fetchone()
        if not row or row['chat_id']!=configured['chat_id'] or row['message_id']!=msg.get('message_id'):raise ValueError('UNBOUND_MESSAGE')
        if row['status']!='PENDING':raise ValueError('PRODUCTION_ALREADY_DECIDED')
        if row['expires']<=time.time():raise ValueError('APPROVAL_EXPIRED')
        _,manifest,report=approvals.checked_candidate(base,row['candidate_id'])
        if manifest_hash(manifest)!=row['manifest_sha256'] or sha(canonical(report))!=row['report_sha256']:raise ValueError('PRODUCTION_VERSION_CHANGED')
        saved=db.execute('SELECT * FROM approvals WHERE nonce=?',(row['proposal_nonce'],)).fetchone()
        if not saved or saved['status']!='PENDING' or saved['message_id']!=row['message_id'] or saved['manifest_sha256']!=row['manifest_sha256'] or saved['report_sha256']!=row['report_sha256']:raise ValueError('UNBOUND_MESSAGE')
        current=time.time();end=current+1800
        db.execute('INSERT INTO updates VALUES(?,?)',(callback_id,current))
        consent='APPROVED' if parts[1]=='y' else 'REJECTED';status='QUEUED' if parts[1]=='y' else 'CANCELLED'
        db.execute('UPDATE approvals SET status=?,actor=?,decision_time=?,expires=?,updated=? WHERE nonce=?',(consent,actor,current,end,current,row['proposal_nonce']))
        db.execute('UPDATE production_requests SET status=?,actor=?,decided=?,window_start=?,window_end=?,updated=? WHERE id=?',(status,actor,current,current,end if status=='QUEUED' else None,current,row['id']))
        db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(current,row['candidate_id'],'SINGLE_ACTION_'+consent,row['id']))
        db.commit()
    return {'id':row['candidate_id'],'request_id':row['id'],'status':'PRODUCTION_QUEUED' if status=='QUEUED' else 'PRODUCTION_CANCELLED','manifest_sha256':row['manifest_sha256']}

def review(base=BASE,configured=None,send=approvals.telegram,channel='technical'):
    if channel=='alerts':return {'status':'Brak gotowych do wykonania reguł tłumiących. Ustalenia i brakujące dowody są pod „Problemy”. Nie potwierdzono FP ani kompletnego testu bezpiecznego wyjątku.','offered':0}
    reasons=[];candidates=ready(base,reasons);results=[offer(cid,base,configured,send) for cid,_,_ in candidates]
    count=sum(r['status']=='REVIEW_SENT' for r in results)
    reason=(blocker(base) or (reasons[0] if reasons else None)) if not results else None
    response={'status':f'Wysłano gotowe propozycje: {count}. Każda ma jeden przycisk „Zatwierdź i wykonaj”.' if count else ('Gotowa propozycja ma już aktywny przycisk powyżej lub jest wykonywana.' if results else 'Obecnie nie ma zmian gotowych do bezpiecznego wykonania. Lista pozostałych ustaleń: „Problemy”. Nie wysłano przycisków zgody.'),'offered':count,'blocker':reason}
    if reason:response['status']+='\n\n'+reason
    return response
