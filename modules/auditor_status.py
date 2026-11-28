"""Read-only, bounded operator view. No raw logs, XML, secrets or private identities."""
import argparse
import datetime as dt
import json
from pathlib import Path
import sqlite3
import subprocess
import time

from auditor_common import BASE,now,read_json

LABELS={
 'health:agents':('Łączność agentów','Część agentów wymaga sprawdzenia połączenia. Nie usuwamy ich automatycznie.','agents'),
 'health:iowait':('Przeciążenie dysku','Operacje dyskowe trwają długo. Może to opóźniać analizę i zapisy raportów.','io'),
 'health:mitre':('Ostrzeżenia MITRE','Wazuh zgłasza problem z wzbogacaniem alertów o techniki ataku. Potrzebna osobna diagnostyka.','mitre'),
 'vt:backlog':('Kolejka sprawdzania plików','Zadania sprawdzania reputacji plików czekają na dostępny limit API.','reputation'),
 'decoder:redundant-sysmon':('Powielone dekodery Sysmon','Przygotowano porządkowanie identycznych definicji; nie wykazano zmniejszenia liczby alertów.','decoders'),
 'noise:200151':('Dużo zdarzeń uruchomienia procesów','Analizujemy powtarzalne zdarzenia bez automatycznego wyciszania detekcji.','process'),
 'noise:200152':('Dużo zdarzeń połączeń sieciowych','Analizujemy szum, zachowując ostrożność wobec nietypowych połączeń.','network'),
 'noise:200153':('Dużo zdarzeń zakończenia procesów','Powtarzający się identyfikator procesu nie dowodzi, że alerty są duplikatami.','termination'),
 'telemetry:Microsoft-Windows-PowerShell/Operational':('Zdarzenia PowerShell','Potrzebna weryfikacja zbierania zdarzeń PowerShell i kontrolowany test detekcji.','telemetry'),
 'telemetry:Microsoft-Windows-Windows Defender/Operational':('Zdarzenia Microsoft Defender','Potrzebna weryfikacja zbierania zdarzeń Defender i kontrolowany test detekcji.','telemetry'),
}
GLOSSARY={
 'io':'Oczekiwanie na dysk może spowalniać cały proces mimo wolnej pamięci i procesora.',
 'mitre':'MITRE ATT&CK porządkuje techniki ataku. Błąd etykiety nie przesądza o braku samej detekcji.',
 'agents':'Agent przekazuje zdarzenia z urządzenia. Brak połączenia wymaga sprawdzenia urządzenia i sieci.',
 'reputation':'Zewnętrzna usługa sprawdza skróty plików; dzienny limit może powodować kolejkę.',
 'decoders':'Dekoder zamienia wpis logu na pola rozumiane przez reguły Wazuh.',
 'process':'Uruchomienia procesów są częste; wyciszenie całej kategorii może ukryć atak.',
 'network':'Zdarzenia sieciowe pozwalają wykrywać nietypowe połączenia i korelacje.',
 'termination':'Zakończenie procesu jest częścią historii jego działania i może wspierać korelację.',
 'suppression':'Wyjątek od alertowania może ukryć także zdarzenie szkodliwe; wymaga wąskich warunków i testów.',
 'telemetry':'Brak alertów z kanału nie dowodzi braku zbierania zdarzeń. Potrzebny jest kontrolowany test.',
}
STAGES={'recovery':'Kontrola odzyskiwania sandboxa','raw_evidence':'Pobranie lokalnych próbek','decoder_intelligence':'Analiza dekoderów','suppression_review':'Ocena istniejących wyjątków','ai_public_report':'Przegląd publicznych analiz AI','mitre_validation':'Weryfikacja danych MITRE','public_mitre_proposals':'Przygotowanie publicznych propozycji','solution_engine':'Ocena możliwych rozwiązań','candidate_preflight':'Kontrola warunków testu','raw_classification':'Klasyfikacja lokalnych dowodów','live_evidence':'Sprawdzenie bieżących alertów','legacy_evidence_classification':'Ocena próbek alertów','candidate_factory':'Przygotowanie kandydata','lab_sync':'Synchronizacja sandboxa','candidate_test':'Test kandydata w sandboxie','approval_offer':'Propozycja dla użytkownika','effectiveness':'Kontrola skuteczności','approval_history':'Zapis historii decyzji','zabbix_metrics':'Aktualizacja metryk','private_test_retention':'Kontrola retencji prywatnych wyników'}
ACTION={'CREATED':'Utworzono zadanie','PRIORITY_CHANGED':'Zmieniono priorytet','NOT_OBSERVED':'Problem nie był widoczny w ostatniej obserwacji','FIRST_REHEARSAL_PASS':'Próba wdrożenia i rollback w sandboxie zakończone poprawnie','CANDIDATE_TESTED_PENDING_HUMAN_REVIEW':'Kandydat przeszedł testy; czeka na decyzję','APPROVAL_OFFERED':'Wysłano propozycję do zatwierdzenia','APPROVAL_APPROVED':'Użytkownik zaakceptował wersję','APPROVAL_REJECTED':'Użytkownik odrzucił propozycję','APPROVAL_DEFERRED':'Użytkownik odłożył decyzję','APPROVAL_RESEND_REQUESTED':'Ponowiono propozycję po zgłoszeniu braku wiadomości'}

def task_text(key):
    if key in LABELS:return LABELS[key]
    if key.startswith('suppression:'):return ('Szeroki wyjątek '+key.split(':',1)[1],'Wyjątek wymaga oceny człowieka i testów zdarzeń, które nadal powinny alarmować.','suppression')
    if key.startswith('telemetry:'):return ('Kontrola kanału Windows','Potrzebna weryfikacja zbierania zdarzeń oraz kontrolowany test detekcji.','telemetry')
    if key.startswith('report:'):return ('Weryfikacja aktualności raportu','Raport wymaga sprawdzenia aktualności lub dostępności.','')
    return ('Zadanie audytora','Wymaga sprawdzenia lokalnego raportu.','')

def report(base,name):
    path=base/'reports'/(name+'.json')
    try:
        data=read_json(path,2*1024*1024)
        return data,{'age_seconds':max(0,round(time.time()-path.stat().st_mtime)),'available':True}
    except (OSError,ValueError,TypeError):return {},{'available':False,'age_seconds':None}

def database(base,name,query,args=()):
    path=base/'database'/name
    if path.is_symlink():raise ValueError('UNSAFE_DATABASE')
    with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.25) as db:
        db.row_factory=sqlite3.Row;db.execute('PRAGMA query_only=ON')
        return [dict(row) for row in db.execute(query,args)]

def runtime(base=BASE):
    if base!=BASE:return {'state':'TEST_FIXTURE','running':False,'activity':'Dane testowe'}
    try:
        p=subprocess.run(['systemctl','show','wazuh-orchestrator.service','-p','ActiveState','-p','SubState','-p','Result','-p','MainPID','-p','ControlGroup'],text=True,capture_output=True,timeout=3,check=True)
        props=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
        running=props.get('ActiveState') in ('active','activating');modules=[];waiting=False
        group=props.get('ControlGroup','')
        if group.startswith('/system.slice/wazuh-orchestrator.service'):
            procs=Path('/sys/fs/cgroup'+group+'/cgroup.procs')
            if procs.exists():
                for pid in procs.read_text().split()[:20]:
                    try:
                        args=(Path('/proc')/pid/'cmdline').read_bytes().split(b'\0')
                        waiting|=(Path('/proc')/pid/'stat').read_text().rsplit(')',1)[1].split()[0]=='D'
                        modules.extend(Path(a.decode(errors='replace')).name for a in args if a.endswith(b'.py'))
                    except OSError:pass
        journal=None
        paths=list((base/'database/candidate-transactions').glob('txn-*.json'))[:100]
        if paths:
            p=max(paths,key=lambda p:p.stat().st_mtime);data=read_json(p,1024*1024)
            journal={'phase':data.get('phase'),'status':data.get('status'),'steps_completed':list(data.get('steps',{}))}
        activity='Oczekiwanie na kolejny cykl'
        if running:activity='Analiza raportów i zadań'
        if 'pipeline.py' in modules:activity='Praca pętli audytora: analiza, sandbox lub zapis wyników'
        if running and journal and journal['phase'] not in ('COMPLETE',None):activity='Testy sandboxa / odtwarzanie stanu bazowego'
        if running and waiting:activity='Czeka na zakończenie operacji systemowej (możliwe I/O dysku)'
        return {'state':props.get('ActiveState'),'running':running,'result':props.get('Result'),'activity':activity,'modules':sorted(set(modules)),'waiting_for_system_operation':waiting,'transaction':journal}
    except (OSError,ValueError,subprocess.SubprocessError):return {'state':'UNKNOWN','running':None,'activity':'Brak bieżącego odczytu usługi'}

def build_status(base=BASE):
    result={'schema':1,'generated':now(),'warnings':[],'links':{'dashboard':'http://192.0.2.15:8788/','reports_bot':'https://t.me/ExampleReportBot','approvals_bot':'https://t.me/ExampleReportBot'},'runtime':runtime(base)}
    pipeline,p_age=report(base,'pipeline-latest');orch,o_age=report(base,'orchestrator-latest')
    result['cycle']={'status':orch.get('status','UNKNOWN'),'started':orch.get('started'),'finished':orch.get('finished'),'last_success':pipeline.get('last_successful_cycle'),'report':o_age,'pipeline_report':p_age,'steps':[{'name':STAGES.get(x['module'],'Kontrola lokalna'),'status':x.get('status'),'result':x.get('detail',{}).get('status')} for x in pipeline.get('results',[])],'schedule':'10 minut po zakończeniu poprzedniego cyklu'}
    try:
        tasks=database(base,'tasks.db','SELECT id,priority,status,present,last_seen FROM tasks WHERE status=\'OPEN\' ORDER BY present DESC,priority,id LIMIT 100')
        for row in tasks:
            title,description,topic=task_text(row['id']);row.update(title=title,description=description,topic=topic)
        result['tasks']=tasks
        result['history']=database(base,'tasks.db','SELECT seq,time,task_id,action FROM history ORDER BY seq DESC LIMIT 60')
        for row in result['history']:row.update(title=task_text(row['task_id'])[0],description=ACTION.get(row['action'],'Zapisano zmianę stanu zadania'))
    except (OSError,ValueError,sqlite3.Error):result['tasks']=[];result['history']=[];result['warnings'].append('Baza zadań chwilowo niedostępna; liczba zadań nie jest wtedy potwierdzona.')
    result['task_counts']={key:sum(row['priority']==key and bool(row['present']) for row in result['tasks']) for key in ('P1','P2','P3')}
    result['open_present']=sum(bool(x['present']) for x in result['tasks']);result['open_historical']=sum(not x['present'] for x in result['tasks'])
    result['candidates']=[]
    for folder in list((base/'proposals/candidates').glob('*'))[:100]:
        try:
            state=read_json(folder/'state.json',16384)
            if state.get('status')=='SUPERSEDED':continue
            manifest=read_json(folder/'manifest.json',1024*1024);test=read_json(folder/'test-report.json',1024*1024) if (folder/'test-report.json').exists() else {}
            item={'id':state['id'],'status':state['status'],'hash':state.get('manifest_sha256'),'title':'Porządkowanie 58 powielonych dekoderów Sysmon' if manifest.get('template')=='remove-identical-sysmon-v1' else 'Propozycja zmiany rulesetu','benefit':'Usunięcie powielonych definicji ułatwi utrzymanie. Nie udowodniono redukcji alertów ani poprawy wydajności.','risk':'Sprawdzono ograniczony zestaw historycznych zdarzeń. Potrzebna ocena człowieka.','test_status':test.get('status','NOT_TESTED'),'test_finished':test.get('finished'),'rollback_verified':test.get('rollback_verified',False),'report_sha256':__import__('hashlib').sha256(__import__('auditor_common').canonical(test)).hexdigest() if test else None}
            steps=test.get('steps',{});item['regressions']={name:{k:v for k,v in row.items() if k in ('total','passed','warnings')} for name,row in steps.items() if 'regression' in name and isinstance(row,dict)}
            try:
                rows=database(base,'approvals.db',"SELECT status,expires,message_id,report_sha256 FROM approvals WHERE candidate_id=? AND status!='REPLACED' ORDER BY updated DESC LIMIT 1",(item['id'],))
                if rows:
                    row=rows[0];item['approval']={'status':row['status'],'expires':dt.datetime.fromtimestamp(row['expires'],dt.timezone.utc).isoformat(),'expired':row['expires']<=time.time(),'message_recorded':row['message_id'] is not None,'version_current':row['report_sha256']==item['report_sha256']}
            except (OSError,ValueError,sqlite3.Error):item['approval']={'status':'UNAVAILABLE'}
            result['candidates'].append(item)
        except (OSError,ValueError,KeyError,TypeError):result['warnings'].append('Nie udało się odczytać jednego z kandydatów.')
    result['checks']={}
    for key,name in (('unit_tests','unit-tests-latest'),('rehearsal','deployment-rehearsal-latest'),('recovery','fault-injection-latest'),('sync','lab-sync-latest'),('sandbox','lab-integrity-latest')):
        data,age=report(base,name);result['checks'][key]={k:data[k] for k in ('status','time','finished','tests_run','rollback_verified','restore_actor','summary') if k in data};result['checks'][key]['report']=age
    health,_=report(base,'effectiveness-latest');result['health']={k:health[k] for k in ('time','resources','manager_diagnostics','assessment') if k in health}
    ai,_=report(base,'ai-latest');models=ai.get('models',[])
    result['ai']={'models_ok':sum(x.get('last_status')=='OK' for x in models),'models_with_errors':sum(x.get('last_status','OK') not in ('OK',None) for x in models),'queue':ai.get('active_tasks',{}),'privacy':'Model otrzymuje wyłącznie publiczne tematy. Lokalne wyniki są dołączane do raportu na serwerze.'}
    explanations,_=report(base,'operator-explanations');result['explanations']={'source':explanations.get('model','Lokalne opisy'),'status':explanations.get('status','LOCAL_FALLBACK'),'topics':explanations.get('topics',GLOSSARY)}
    for row in result['tasks']:row['explanation']=result['explanations']['topics'].get(row['topic'],GLOSSARY.get(row['topic'],''))
    deployed=[]
    for p in list((base/'database/deployments').glob('*.json'))[:100]:
        try:r=read_json(p,1024*1024);deployed.append({'phase':r.get('phase'),'finished':r.get('finished')})
        except (OSError,ValueError):result['warnings'].append('Niepełny odczyt dziennika wdrożeń.')
    result['deployments']={'recorded':len(deployed),'successful':sum(x['phase']=='DEPLOYED' for x in deployed),'latest':deployed[-1] if deployed else None,'first_release_authorized':Path('/etc/wazuh-auditor/production-release.json').exists() if base==BASE else False}
    try:
        import production_workflow
        result['production']=production_workflow.view(base)
    except (OSError,ValueError,sqlite3.Error):result['production']={'enabled':False,'requests':[],'status':'UNAVAILABLE'};result['warnings'].append('Odczyt kolejki wdrożeń chwilowo niedostępny.')
    receipt,_=report(base,'telegram-report-latest');result['telegram']={k:receipt[k] for k in ('status','time','kind','message_ids','destination_bot','next_reports','error_type') if k in receipt};result['telegram']['schedule']='Codziennie o 08:00 i 20:00 — Europe/Warsaw'
    result['monitoring']={}
    for key,name in [('machine','machine-telemetry-latest'),('references','reference-updates-latest'),('vulnerabilities','vulnerabilities-latest'),('security_alerts','security-alerts-latest'),('documents','technical-report-latest')]:
        data,age=report(base,name)
        if key=='vulnerabilities':data={k:data[k] for k in ('time','status','total_package_findings','distinct_cves','severity','new','resolved_since_previous') if k in data}
        if key=='security_alerts':data={k:data[k] for k in ('time','status','new_events','count','lag_seconds') if k in data}
        result['monitoring'][key]={**data,'freshness':age}
    adaptive,age=report(base,'adaptive-agent-latest')
    result['adaptive']={'time':adaptive.get('time'),'counts':adaptive.get('counts',{}),'freshness':age,'cases':[{'domain':c.get('domain'),'status':c.get('status'),'steps':c.get('steps'),'updated':c.get('updated'),'next_run':c.get('next_run'),'last_tool':c.get('last_tool'),'last_result':c.get('last_result'),'sources_count':len(c.get('sources',[]))} for c in adaptive.get('cases',[])[:20]]}
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);args=p.parse_args();print(json.dumps(build_status(args.base),ensure_ascii=False))

if __name__=='__main__':main()
