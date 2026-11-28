"""AI edits a fixed public glossary. Never accepts local observations as prompt input."""
import json,re,sys,time
from auditor_common import BASE,atomic,locked,now,read_json
from auditor_status import GLOSSARY

VERSION='public-operator-language-v1'

def public_prompt():
    return ('Napisz proste polskie objaśnienia PUBLICZNYCH pojęć Wazuh/SOC dla operatora. '
            'Nie opisuj żadnego istniejącego środowiska, bieżących wyników, osób ani zdarzeń. '
            'Nie wydawaj poleceń, nie zalecaj zmian, nie podawaj liczb, adresów ani URL. '
            'Każde objaśnienie: jedno lub dwa zdania, 40-280 znaków, zwykły tekst. '
            'Zwróć wyłącznie JSON {"topics":{...}} z dokładnie podanymi kluczami. '
            'Poniżej stały publiczny słownik terminów, bez danych z infrastruktury: '+json.dumps(GLOSSARY,ensure_ascii=False))

def validate(answer):
    text=answer.strip();match=re.fullmatch(r'```(?:json)?\s*(.*?)\s*```',text,re.S|re.I)
    result=json.loads(match[1] if match else text)
    if not isinstance(result,dict) or set(result)!= {'topics'} or not isinstance(result['topics'],dict) or set(result['topics'])!=set(GLOSSARY):raise ValueError('INVALID_PUBLIC_GLOSSARY')
    for value in result['topics'].values():
        if not isinstance(value,str) or not 40<=len(value)<=280 or re.search(r'https?://|\b(?:sudo|systemctl|ssh|token|password)\b|\d|[<>`{}]',value,re.I):raise ValueError('INVALID_PUBLIC_EXPLANATION')
    return result['topics']

def ensure(base=BASE):
    path=base/'reports/operator-explanations.json'
    if path.exists():
        cached=read_json(path)
        if cached.get('version')==VERSION and cached.get('status')=='AI_PUBLIC_GLOSSARY':return cached
    sys.path.insert(0,str(base));import ai_worker as w
    fallback={'time':now(),'version':VERSION,'status':'LOCAL_FALLBACK','topics':GLOSSARY,'scope':'Static public terms only; no local findings, logs or configuration submitted.'}
    with locked(base/'database/ai.lock'):
        cfg=w.config()
        if not cfg.get('enabled'):atomic(path,fallback);return fallback
        with w.dbopen(base/'database/ai.db') as db:
            if w.state(db,'auth_blocked_until',0)>time.time():
                fallback['last_error']='SHARED_AUTH_BLOCK';atomic(path,fallback);return fallback
            progress=w.state(db,VERSION,{'attempts':0});prompt=public_prompt();reserve=w.reserve_tokens(prompt)
            for mid in ('gemini-3.5-flash-lite','gemini-3.1-flash-lite'):
                if progress['attempts']>=2:break
                model=next((m for m in cfg['models'] if m['id']==mid),None)
                if not model:continue
                current=time.time();quota=w.quota(db,model,current)
                if quota['blocked_until']>current or not quota['rpm_left'] or not quota['rpd_left'] or quota['tpm_left']<reserve:continue
                progress['attempts']+=1
                with db:
                    usage=db.execute('INSERT INTO api_usage(model,ts,reserved,status) VALUES(?,?,?,?)',(mid,current,reserve,'RESERVED')).lastrowid
                    w.setstate(db,VERSION,progress)
                actual=None;retry=0;topics=None
                try:
                    answer,actual=w.generate(mid,(w.CONF/'gemini.key').read_text().strip(),prompt)
                    topics=validate(answer);status='OK'
                except w.APIError as error:status,retry=error.status,error.retry
                except (ValueError,TypeError,KeyError):status='INVALID_PUBLIC_GLOSSARY'
                ended=time.time()
                with db:
                    db.execute('UPDATE api_usage SET actual=?,status=?,seconds=? WHERE id=?',(actual,status,ended-current,usage))
                    if topics:
                        db.execute("INSERT INTO model_health(model,failures,blocked_until,last_status,last_success) VALUES(?,0,0,'OK',?) ON CONFLICT(model) DO UPDATE SET failures=0,blocked_until=0,last_status='OK',last_success=excluded.last_success",(mid,ended))
                    else:w.mark_failure(db,mid,status,retry,cfg,ended)
                    w.setstate(db,VERSION,progress)
                if topics:
                    result={**fallback,'status':'AI_PUBLIC_GLOSSARY','model':mid,'topics':topics};atomic(path,result);return result
                fallback['last_error']=status
                if status=='HTTP_401':
                    with db:w.setstate(db,'auth_blocked_until',ended+3600)
                    break
    atomic(path,fallback);return fallback

if __name__=='__main__':
    try:r=ensure();print(json.dumps({k:r[k] for k in ('time','status','model') if k in r}))
    except BlockingIOError:print('{"status":"DEFERRED_SHARED_AI_LOCK"}')
