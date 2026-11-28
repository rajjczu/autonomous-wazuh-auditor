#!/usr/bin/env python3
"""Local advisory proposals; never executes AI text or changes Wazuh."""
import argparse, datetime as dt, hashlib, json, os, sqlite3, tempfile, time, fcntl
from pathlib import Path
BASE=Path('/opt/wazuh-auditor')
PLANS={
'health:iowait': ('Obserwacja macierzy', ['Monitorować trend I/O Wait; bez benchmarku i restartu.'], ['Porównać kolejne próbki bez dodatkowego obciążenia.']),
'health:agents': ('Weryfikacja nieaktywnych agentów', ['Porównać inwentarz z agent_control -l; potwierdzić przeznaczenie nieaktywnych agentów.'], ['Sprawdzić status i ostatni kontakt; nie usuwać agentów.']),
'health:mitre': ('Diagnostyka wzbogacania MITRE', ['Porównać techniki w SQLite z ostrzeżeniami silnika; zaplanować kontrolowany restart wyłącznie po zgodzie.'], ['Wykonać walidację konfiguracji i Detection Lab; sprawdzić nowe ostrzeżenia po ewentualnej naprawie.']),
'vt:backlog': ('Optymalizacja kolejki VirusTotal', ['Porównać tempo napływu unikalnych hashy i obsługi kolejki; zweryfikować zakres FIM.'], ['Sprawdzić wiek kolejki i zachowanie detekcji dla plików testowych; nie zwiększać limitu ani nie usuwać kolejki.'])}
def plan(key):
    if key in PLANS: return PLANS[key]
    if key in ('noise:200151','noise:200152','noise:200153'):
        return ('Precyzyjna redukcja szumu '+key.split(':')[1], ['Sprawdzić pełne XML reguły i zależności tranzytywne; zebrać lokalnie reprezentatywne zdarzenia z łącznymi polami host, proces, użytkownik i kontekst.'], ['Test pozytywny znanego zachowania; negatywny dla zmienionego użytkownika, procesu lub kontekstu; regresja reguł zależnych.'])
    if key in ('telemetry:Microsoft-Windows-PowerShell/Operational','telemetry:Microsoft-Windows-Windows Defender/Operational'):
        return ('Weryfikacja kanału '+key.split(':',1)[1], ['Sprawdzić efektywną konfigurację Windows i obecność zdarzeń w kanale; dopiero potem przygotować zmianę localfile.'], ['Potwierdzić zdarzenie na endpoincie, odbiór przez manager i odpowiednią detekcję.'])
    return None

def build(rows,state,research,now):
    rr={r['id']:r for r in research.get('tasks',[]) if isinstance(r,dict) and 'id' in r}; out=[]
    for row in rows:
        key=row['id']; p=plan(key); s=state.get(key,{}); r=rr.get(key,{})
        reasons=[]; evidence=None
        if not p: reasons.append('UNSUPPORTED_TASK')
        if not -60<=now-dt.datetime.fromisoformat(row['last_seen']).timestamp()<=1800: reasons.append('STALE_QUEUE')
        if s.get('status')!='HOLD_MANUAL_REVIEW' or not 0<=now-s.get('epoch',0)<=8*3600: reasons.append('MISSING_OR_STALE_DIAGNOSIS')
        else: evidence=s.get('result',{}).get('diagnosis',{}).get('evidence')
        if evidence is None: reasons.append('MISSING_EVIDENCE')
        primary=r.get('primary_json') or {}; review=r.get('reviewer_json') or {}; sources=r.get('sources') or []
        ids={x.get('id') for x in sources if isinstance(x,dict) and x.get('sha256') and x.get('url')}
        if key!='health:iowait':
            if not r.get('eligible_now') or not 0<=now-(r.get('updated') or 0)<=7*86400: reasons.append('RESEARCH_MISSING_OR_STALE')
            if primary.get('verdict')!='GUIDANCE_SUPPORTED': reasons.append('PRIMARY_NOT_SUPPORTED')
            if review.get('verdict')!='AGREE' or not r.get('reviewer_model') or r.get('primary_model')==r.get('reviewer_model'): reasons.append('NO_INDEPENDENT_AGREEMENT')
            for obj in (primary,review):
                if not obj.get('citations') or not set(obj['citations'])<=ids: reasons.append('UNVERIFIED_CITATIONS'); break
        else: reasons.append('OBSERVE_ONLY')
        core={'task_id':key,'priority':row['priority'],'title':p[0] if p else key,'steps':p[1] if p else [],'test_plan':p[2] if p else [],'evidence':evidence,'research':{'primary':primary,'review':review,'primary_model':r.get('primary_model'),'reviewer_model':r.get('reviewer_model'),'sources':[{k:x.get(k) for k in ('id','url','sha256')} for x in sources if isinstance(x,dict)]},'blockers':reasons,'status':'HOLD' if reasons else 'DIAGNOSTIC_PLAN_READY','deployment_allowed':False,'rollback':'Nie dotyczy: plan nie wprowadza zmian; przyszła poprawka wymaga osobnego backupu i rollbacku.'}
        core['proposal_id']=hashlib.sha256(json.dumps(core,sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:24]; out.append(core)
    return out

def main():
    os.umask(0o077); ap=argparse.ArgumentParser(); ap.add_argument('--base',type=Path,default=BASE); a=ap.parse_args(); b=a.base
    with (b/'proposals'/'solution-engine.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('{"status":"BUSY"}'); return
        with sqlite3.connect((b/'database/tasks.db').resolve().as_uri()+'?mode=ro',uri=True,timeout=5) as db:
            db.row_factory=sqlite3.Row; db.execute('PRAGMA query_only=ON'); rows=[dict(r) for r in db.execute("SELECT id,priority,last_seen FROM tasks WHERE status='OPEN' AND present=1 ORDER BY priority,id")]
        state=json.loads((b/'reports/task-executor-state.json').read_text()); research=json.loads((b/'reports/research-dispatcher-latest.json').read_text())
        now=time.time(); proposals=build(rows,state,research,now); report={'version':'2.0','time':dt.datetime.now(dt.timezone.utc).isoformat(),'scope':'Advisory only; no XML generation, execution or deployment','proposals':proposals}
        dest=b/'proposals/solution-engine-latest.json'; fd,tmp=tempfile.mkstemp(dir=dest.parent,prefix='.solution-')
        try:
            with os.fdopen(fd,'w') as f: json.dump(report,f,ensure_ascii=False,indent=2)
            os.replace(tmp,dest)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        print(json.dumps({'report':str(dest),'proposals':[{k:x[k] for k in ('task_id','status','blockers')} for x in proposals]},ensure_ascii=False,indent=2))
if __name__=='__main__': main()
