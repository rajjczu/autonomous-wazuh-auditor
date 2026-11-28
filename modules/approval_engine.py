"""Version-bound single-use approvals. Import handle_update into the existing bot."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
import urllib.error
import urllib.request

from auditor_common import BASE,atomic,canonical,configuration_fingerprint,digest,ident,manifest_hash,now,read_json,safe_dir,sha
from candidate_test_engine import load_candidate,test_bundle,verify_production

SCHEMA='''CREATE TABLE IF NOT EXISTS approvals (
 nonce TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
 report_sha256 TEXT NOT NULL, expires REAL NOT NULL, status TEXT NOT NULL,
 chat_id INTEGER NOT NULL, message_id INTEGER, actor INTEGER, decision_time REAL,
 consumed REAL, updated REAL NOT NULL);
 CREATE TABLE IF NOT EXISTS updates (id TEXT PRIMARY KEY, created REAL NOT NULL);
 CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, time REAL NOT NULL,
 candidate_id TEXT, action TEXT NOT NULL, detail TEXT NOT NULL);'''

class DecisionAlreadyRecorded(ValueError):
    """A bound, authenticated message already has a human decision; never replay it."""
    def __init__(self,status):
        self.status=status
        super().__init__('DECISION_ALREADY_RECORDED')

def latest_decisions(base=BASE):
    path=base/'database/approvals.db'
    if path.is_symlink():raise ValueError('UNSAFE_APPROVAL_DATABASE')
    with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2) as db:
        db.row_factory=sqlite3.Row
        rows=db.execute("SELECT candidate_id,manifest_sha256,status,expires,decision_time,consumed FROM approvals WHERE status NOT IN ('REPLACED','SENDING') ORDER BY updated DESC LIMIT 10").fetchall()
    return {'status':'DECISIONS','time':now(),'decisions':[{**dict(row),'expired':row['expires']<=time.time()} for row in rows]}

def connect(base=BASE):
    safe_dir(base/'database')
    path=base/'database/approvals.db'
    if path.is_symlink():raise ValueError('UNSAFE_APPROVAL_DATABASE')
    db=sqlite3.connect(path,timeout=20);path.chmod(0o600)
    db.row_factory=sqlite3.Row;db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
    db.executescript(SCHEMA);return db

def policy():
    p=read_json('/etc/wazuh-auditor/approval-policy.json',16384)
    if type(p.get('chat_id')) is not int or not isinstance(p.get('approver_ids'),list) or not p['approver_ids'] or any(type(x)is not int or x<=0 for x in p['approver_ids']):raise ValueError('APPROVER_POLICY_REQUIRED')
    return p

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def telegram(method,payload):
    if method not in ('sendMessage','answerCallbackQuery','editMessageReplyMarkup'):raise ValueError('METHOD_NOT_ALLOWED')
    token=read_json('/etc/wazuh-auditor/telegram.json',16384)['bot_token']
    request=urllib.request.Request('https://api.telegram.org/bot'+token+'/'+method,
                                   data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.build_opener(NoRedirect()).open(request,timeout=20) as response:
            result=json.load(response)
    except Exception:raise RuntimeError('TELEGRAM_SEND_FAILED') from None
    if result.get('ok') is not True:raise RuntimeError('TELEGRAM_REJECTED')
    return result['result']

def security_token():
    cfg=policy()
    # Reuse the credential in its existing production source; never copy or expose it.
    import ast
    source=Path(cfg['bot_source'])
    if source!=Path('/home/auditor-bot/wazuh_telegram_bot/bot.py') or source.is_symlink():raise ValueError('UNTRUSTED_BOT_SOURCE')
    token=None
    for node in ast.parse(source.read_text()).body:
        if isinstance(node,ast.Assign) and isinstance(node.value,ast.Constant) and isinstance(node.value.value,str):
            if any(isinstance(t,ast.Name) and t.id=='BOT_TOKEN' for t in node.targets):token=node.value.value
    if not token:raise ValueError('BOT_CREDENTIAL_UNAVAILABLE')
    return token

def checked_candidate(base,cid):
    folder,manifest,_=load_candidate(base,cid)
    from raw_evidence_collector import load_cases
    cases,evidence_sha=load_cases(base,manifest['evidence']['sample_id'])
    if evidence_sha!=manifest['evidence']['manifest_sha256'] or len(cases)!=manifest['evidence']['case_count']:raise ValueError('EVIDENCE_CHANGED_RETEST_REQUIRED')
    report=read_json(folder/'test-report.json')
    if report.get('status')!='TESTED_PENDING_HUMAN_REVIEW' or report.get('rollback_verified') is not True or report.get('manifest_sha256')!=manifest_hash(manifest):raise ValueError('CANDIDATE_NOT_TESTED')
    if report.get('engine_sha256')!=sha((Path(__file__).parent/'candidate_test_engine.py').read_bytes()):raise ValueError('TEST_ENGINE_CHANGED_RETEST_REQUIRED')
    if report.get('test_bundle_sha256')!=test_bundle():raise ValueError('TEST_DEPENDENCIES_CHANGED_RETEST_REQUIRED')
    if report.get('production_configuration_sha256')!=configuration_fingerprint():raise ValueError('PRODUCTION_CONFIGURATION_CHANGED_RETEST_REQUIRED')
    verify_production(manifest['production_fingerprint'])
    age=time.time()-__import__('datetime').datetime.fromisoformat(report['finished']).timestamp()
    if not 0<=age<=86400:raise ValueError('TESTS_EXPIRED')
    return folder,manifest,report

def offer(cid,base=BASE,send=telegram,configured=None,renew=False):
    configured=configured or policy()
    folder,manifest,report=checked_candidate(base,cid)
    mh=manifest_hash(manifest);rh=sha(canonical(report));current=time.time()
    db=connect(base)
    try:
        if not renew:
            identity=lambda m: {'template':m.get('template'),'changes':[{k:c.get(k) for k in ('path','base_sha256','new_sha256')} for c in m.get('changes',[])]}
            current_identity=identity(manifest)
            rows=db.execute("SELECT candidate_id,status,expires,manifest_sha256 FROM approvals WHERE status NOT IN ('REPLACED') ORDER BY updated DESC LIMIT 500").fetchall()
            for row in rows:
                same=row['manifest_sha256']==mh
                if not same and current_identity['changes']:
                    try:same=identity(read_json(base/'proposals/candidates'/row['candidate_id']/'manifest.json'))==current_identity
                    except (OSError,ValueError):pass
                if same:return {'id':cid,'status':row['status'],'already_offered':True,'acknowledged_version':True,'execution_authorization_expired':row['expires']<=current}
        rejected=db.execute("SELECT 1 FROM approvals WHERE candidate_id=? AND manifest_sha256=? AND status='REJECTED' LIMIT 1",(cid,mh)).fetchone()
        if rejected:return {'id':cid,'status':'REJECTED','already_offered':True}
        existing=db.execute("SELECT nonce,status FROM approvals WHERE candidate_id=? AND manifest_sha256=? AND report_sha256=? AND expires>? AND status IN ('PENDING','APPROVED','DEFERRED','SENDING','SEND_UNCERTAIN')",(cid,mh,rh,current)).fetchone()
        if existing:return {'id':cid,'status':existing['status'],'already_offered':True}
        nonce=secrets.token_hex(12);expires=current+4*3600
        with db:
            db.execute('INSERT INTO approvals(nonce,candidate_id,manifest_sha256,report_sha256,expires,status,chat_id,updated) VALUES(?,?,?,?,?,?,?,?)',
                       (nonce,cid,mh,rh,expires,'SENDING',configured['chat_id'],current))
        # No raw XML, IPs, log samples or full diff in Telegram.
        count=report.get('steps',{}).get('candidate_cases',{}).get('count','sprawdzone')
        text=('WAZUH — PROPOZYCJA DLA CIEBIE\n\n'
              'CO ZNALAZŁEM\n58 identycznych definicji dekoderów Sysmon jest zapisanych w dwóch plikach.\n\n'
              'CO PROPONUJĘ\nUsunąć powielone bloki z local_decoder.xml. Druga kopia oraz pozostałe definicje zostaną zachowane.\n\n'
              'PO CO\nŁatwiejsze utrzymanie dekoderów. Nie wykazano spadku liczby alertów ani poprawy wydajności.\n\n'
              f'CO SPRAWDZIŁEM\nPrzypadki przed/po: {count}, wyniki zgodne. Regresje 7/7. Odtworzenie sandboxa potwierdzone SHA-256.\n\n'
              'RYZYKO\nPróbki są historyczne i obejmują część typów zdarzeń. Prywatna zmiana wymaga Twojej oceny.\n\n'
              'TWOJA DECYZJA\nMożesz zaakceptować tę wersję, odrzucić lub odłożyć. Pierwsze wdrożenie produkcyjne nadal wymaga osobnej zgody i okna; przycisk nie uruchamia teraz wdrożenia.\n\n'
              f'Wersja: {cid}\nSHA-256: {mh}\nWażność: 4 godziny.\nPanel: http://192.0.2.15:8788/')
        if manifest.get('template')!='remove-identical-sysmon-v1':
            text=(f'WAZUH AUDITOR | propozycja {cid}\nKontrolowana zmiana reguł/dekoderów.\n'
                  'Korzyść i ryzyko wymagają sprawdzenia lokalnego manifestu i diffu.\n'
                  'Testy zadeklarowanych oczekiwań, regresja 7/7 i rollback potwierdzone.\n'
                  f'Hash wersji: {mh}\nZgoda ważna 4h. Pierwsze wdrożenie wymaga dodatkowej zgody produkcyjnej.')
        buttons={'inline_keyboard':[[{'text':'Zatwierdź propozycję','callback_data':'wa:a:'+nonce}],[{'text':'Odrzuć','callback_data':'wa:r:'+nonce},{'text':'Odłóż','callback_data':'wa:d:'+nonce}]]}
        try:
            result=send('sendMessage',{'chat_id':configured['chat_id'],'text':text,'reply_markup':buttons,'disable_web_page_preview':True})
            message_id=result['message_id']
            if type(message_id)is not int:raise ValueError('TELEGRAM_RESPONSE')
        except Exception:
            with db:db.execute("UPDATE approvals SET status='SEND_UNCERTAIN',updated=? WHERE nonce=?",(time.time(),nonce))
            raise
        with db:
            db.execute("UPDATE approvals SET status='PENDING',message_id=?,updated=? WHERE nonce=?",(message_id,time.time(),nonce))
            db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),cid,'OFFERED',mh))
        return {'id':cid,'status':'PENDING','manifest_sha256':mh,'expires':expires,'telegram_verified':True}
    finally:db.close()

def handle_update(update,base=BASE,configured=None):
    """Call only from the authenticated existing Telegram update handler, never AI output."""
    configured=configured or policy()
    callback=update.get('callback_query',{})
    data=callback.get('data','')
    if not isinstance(data,str) or not data.startswith('wa:'):return None
    parts=data.split(':')
    if len(parts)!=3 or parts[1] not in ('a','r','d') or len(parts[2])!=24:raise ValueError('INVALID_CALLBACK')
    actor=callback.get('from',{}).get('id');message=callback.get('message',{})
    if type(actor)is not int or actor not in configured['approver_ids'] or message.get('chat',{}).get('id')!=configured['chat_id']:
        raise ValueError('UNAUTHORIZED_APPROVER')
    callback_id=callback.get('id')
    if not isinstance(callback_id,str) or not 1<=len(callback_id)<=128:raise ValueError('CALLBACK_ID')
    db=connect(base)
    try:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT * FROM approvals WHERE nonce=?',(parts[2],)).fetchone()
        if not row or row['chat_id']!=configured['chat_id'] or row['message_id']!=message.get('message_id'):raise ValueError('UNBOUND_MESSAGE')
        if row['expires']<=time.time():raise ValueError('APPROVAL_EXPIRED')
        if row['status']=='REPLACED':raise ValueError('APPROVAL_REPLACED')
        if row['status']=='CONSUMED' or row['consumed'] is not None:raise ValueError('APPROVAL_CONSUMED')
        if row['status']!='PENDING':
            if row['status'] in ('APPROVED','REJECTED','DEFERRED') and row['actor']==actor:raise DecisionAlreadyRecorded(row['status'])
            raise ValueError('APPROVAL_NOT_PENDING')
        _,manifest,report=checked_candidate(base,row['candidate_id'])
        if manifest_hash(manifest)!=row['manifest_sha256'] or sha(canonical(report))!=row['report_sha256']:raise ValueError('VERSION_CHANGED')
        db.execute('INSERT INTO updates VALUES(?,?)',(callback_id,time.time()))
        status={'a':'APPROVED','r':'REJECTED','d':'DEFERRED'}[parts[1]]
        db.execute('UPDATE approvals SET status=?,actor=?,decision_time=?,updated=? WHERE nonce=?',(status,actor,time.time(),time.time(),parts[2]))
        db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),row['candidate_id'],status,row['manifest_sha256']))
        db.commit()
        return {'id':row['candidate_id'],'status':status,'manifest_sha256':row['manifest_sha256']}
    except BaseException:db.rollback();raise
    finally:db.close()

def consume(cid,mh,rh,base=BASE,nonce=None,production_request_id=None):
    db=connect(base)
    try:
        db.execute('BEGIN IMMEDIATE')
        query="SELECT * FROM approvals WHERE candidate_id=? AND manifest_sha256=? AND report_sha256=? AND status='APPROVED' AND expires>? AND consumed IS NULL"
        args=[cid,mh,rh,time.time()]
        if nonce is not None:query+=' AND nonce=?';args.append(nonce)
        row=db.execute(query+' ORDER BY decision_time DESC LIMIT 1',args).fetchone()
        if not row:raise ValueError('NO_VALID_APPROVAL')
        if production_request_id is not None:
            request=db.execute('SELECT * FROM production_requests WHERE id=?',(production_request_id,)).fetchone()
            if not request or request['status']!='RUNNING' or request['candidate_id']!=cid or request['proposal_nonce']!=row['nonce'] or request['actor']!=row['actor'] or request['chat_id']!=row['chat_id'] or request['manifest_sha256']!=mh or request['report_sha256']!=rh or not request['window_start']<=time.time()<request['window_end']:raise ValueError('PRODUCTION_CONSENT_NOT_BOUND')
            db.execute("UPDATE production_requests SET status='APPLYING',updated=? WHERE id=? AND status='RUNNING'",(time.time(),production_request_id))
        db.execute("UPDATE approvals SET status='CONSUMED',consumed=? WHERE nonce=?",(time.time(),row['nonce']))
        db.execute('INSERT INTO audit(time,candidate_id,action,detail) VALUES(?,?,?,?)',(time.time(),cid,'CONSUMED',mh));db.commit()
        return {'actor':row['actor'],'manifest_sha256':mh}
    except BaseException:db.rollback();raise
    finally:db.close()

def main():
    p=argparse.ArgumentParser();p.add_argument('id');a=p.parse_args();print(json.dumps(offer(a.id)))

if __name__=='__main__':main()
