"""Read-only Indexer security watch. Fixed endpoints; no package installation or rule changes."""
import base64,collections,datetime as dt,gzip,json,ssl,time,urllib.request,urllib.error,re,subprocess
from pathlib import Path
from auditor_common import BASE,atomic,canonical,now,read_json,sha
import monitor_store as store

UTC=dt.timezone.utc
FIELDS_ALERT=['timestamp','agent.id','agent.name','rule.id','rule.level','rule.description','rule.mitre.id']
FIELDS_VULN=['agent.id','agent.name','host.os.name','host.os.type','host.os.version','package.name','package.version','package.architecture','vulnerability.id','vulnerability.severity','vulnerability.score.base','vulnerability.description','vulnerability.detected_at','vulnerability.reference','vulnerability.scanner.condition','vulnerability.scanner.reference','vulnerability.under_evaluation']

class Indexer:
    def __init__(self,inventory=False):
        self.index='wazuh-states-vulnerabilities-*' if inventory else 'wazuh-alerts-4.x-*'
        self.headers={'Content-Type':'application/json'}
        cfg=read_json('/etc/wazuh-auditor/indexer.json',16384)
        if cfg['url']!='https://127.0.0.1:9200':raise ValueError('UNTRUSTED_INDEXER')
        ctx=ssl.create_default_context(cafile=cfg['ca_file'])
        if inventory:
            # Existing local certificate, used only for fixed read endpoints. Never exported.
            ctx.load_cert_chain('/etc/wazuh-indexer/certs/admin.pem','/etc/wazuh-indexer/certs/admin-key.pem')
        else:
            if cfg['username']!='wazuh-auditor-ro':raise ValueError('UNTRUSTED_ACCOUNT')
            self.headers['Authorization']='Basic '+base64.b64encode((cfg['username']+':'+cfg['password']).encode()).decode()
        from alert_intelligence import NoRedirect
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ctx))
    def call(self,path,body,method='POST'):
        if path not in ('/'+self.index+'/_search?scroll=2m&allow_partial_search_results=false','/_search/scroll'):raise ValueError('INDEXER_ENDPOINT_DENIED')
        req=urllib.request.Request('https://127.0.0.1:9200'+path,data=json.dumps(body).encode(),headers=self.headers,method=method)
        try:
            with self.opener.open(req,timeout=90) as response:raw=response.read(16*1024*1024+1)
        except Exception as e:raise RuntimeError('INDEXER_READ_'+str(getattr(e,'code',type(e).__name__))) from None
        if len(raw)>16*1024*1024:raise ValueError('INDEXER_RESPONSE_TOO_LARGE')
        data=json.loads(raw)
        if data.get('timed_out') or data.get('_shards',{}).get('failed') or data.get('terminated_early'):raise ValueError('INCOMPLETE_INDEXER_QUERY')
        return data
    def scan(self,query,fields,limit=100000):
        scroll=None;rows=[];expected=None
        try:
            data=self.call('/'+self.index+'/_search?scroll=2m&allow_partial_search_results=false',{'size':1000,'track_total_hits':True,'sort':['_doc'],'query':query,'_source':fields,'timeout':'60s'})
            total=data['hits']['total']
            if total['relation']!='eq' or total['value']>limit:raise ValueError('INVENTORY_LIMIT_OR_INEXACT_TOTAL')
            expected=total['value']
            while True:
                scroll=data.get('_scroll_id',scroll);hits=data['hits']['hits']
                if not hits:break
                rows.extend(hits)
                if len(rows)>limit:raise ValueError('QUERY_LIMIT_EXCEEDED')
                if not scroll:
                    if len(rows)==expected:break
                    raise ValueError('SCROLL_MISSING')
                data=self.call('/_search/scroll',{'scroll':'2m','scroll_id':scroll})
            if len(rows)!=expected:raise ValueError('PARTIAL_INVENTORY')
            return rows
        finally:
            if scroll:
                try:self.call('/_search/scroll',{'scroll_id':[scroll]},'DELETE')
                except Exception:pass

def clean(value,maximum=800):
    return ''.join(c if c>=' ' else ' ' for c in str(value or ''))[:maximum]

def alert_record(hit):
    s=hit['_source'];r=s.get('rule',{});a=s.get('agent',{})
    return {'id':sha(canonical([hit.get('_index'),hit['_id']])),'timestamp':clean(s.get('timestamp'),60),
            'agent_id':clean(a.get('id'),20),'agent':clean(a.get('name'),100),
            'rule_id':clean(r.get('id'),30),'level':int(r.get('level',0)),
            'description':clean(r.get('description'),500),'mitre':r.get('mitre',{}).get('id',[])[:20]}

def alerts(base=BASE,client=None,epoch=None):
    epoch=epoch or time.time();client=client or Indexer()
    with store.connect(base) as db:
        checkpoint=store.get(db,'alert_checkpoint',epoch-900)
        start=max(0,checkpoint-120);end=epoch-5
        # Bound each catch-up interval. Advance only after a complete scroll and durable notice reservations.
        end=min(end,checkpoint+3600)
        query={'bool':{'filter':[{'range':{'timestamp':{'gte':dt.datetime.fromtimestamp(start,UTC).isoformat(),'lt':dt.datetime.fromtimestamp(end,UTC).isoformat()}}},{'range':{'rule.level':{'gte':12}}}]}}
        rows=[alert_record(h) for h in client.scan(query,FIELDS_ALERT,50000)]
        unseen=[r for r in rows if not db.execute('SELECT 1 FROM notices WHERE key=?',('alert:'+r['id'],)).fetchone()]
        groups=collections.defaultdict(list)
        for row in unseen:groups['CRITICAL' if row['level']>=15 else 'HIGH'].append(row)
        from approval_engine import security_token,policy,NoRedirect
        token=security_token();chat=policy()['chat_id']
        for severity in ('CRITICAL','HIGH'):
            group=groups.get(severity,[])
            if not group:continue
            keys=['alert:'+r['id'] for r in group]
            with db:
                for key in keys:db.execute('INSERT OR IGNORE INTO notices VALUES(?,?,?,?)',(key,epoch,'SENDING','SECURITY_ALERT'))
            counts=collections.Counter((r['agent'] or r['agent_id'],r['rule_id'],r['level'],r['description']) for r in group)
            details='\n'.join(f"• {host}: reguła {rid}, poziom {level}, {count} zdarzeń — {description[:140]}" for (host,rid,level,description),count in counts.most_common(10))
            text=('WAZUH — '+('KRYTYCZNE' if severity=='CRITICAL' else 'WYSOKIE')+f" ALERTY\nNowe zdarzenia: {len(group)}; grupy host/reguła: {len(counts)}.\n"+details+"\nWPŁYW: możliwe naruszenie bezpieczeństwa; poziom nie potwierdza włamania.\nPROPOZYCJA ROZWIĄZANIA: sprawdź pełne zdarzenia w Dashboardzie, kontekst procesu, konto i połączenia. Poziom nie potwierdza włamania. Nie wykonano automatycznej izolacji hosta.\nTo kanał alarmów i podatności. Obsługa rozwiązań problemów: @ExampleReportBot.")
            request=urllib.request.Request('https://api.telegram.org/bot'+token+'/sendMessage',data=json.dumps({'chat_id':chat,'text':text[:3900],'disable_web_page_preview':True}).encode(),headers={'Content-Type':'application/json'})
            try:
                with urllib.request.build_opener(NoRedirect()).open(request,timeout=20) as response:result=json.load(response)
                if result.get('ok') is not True or result.get('result',{}).get('chat',{}).get('id')!=chat:raise RuntimeError('ALERT_SEND_NOT_CONFIRMED')
                status='SENT'
            except Exception:status='SEND_UNCERTAIN'
            with db:
                for key in keys:db.execute('UPDATE notices SET status=? WHERE key=?',(status,key))
        store.put(db,'alert_checkpoint',end)
        report={'time':now(),'status':'OK','window_start':start,'checkpoint':end,'lag_seconds':round(epoch-end),'initial_backfill_minutes':15,'late_arrival_overlap_seconds':120,'count':len(rows),'new_events':len(unseen),'notifications':len(groups),'latest':rows[-30:],'scope':'Poziomy >=12; >=15 krytyczne. Zdarzenia spóźnione o ponad 120 s mogą wymagać analizy historycznej.'}
        atomic(base/'reports/security-alerts-latest.json',report)
        return report

def vulnerability_record(hit):
    s=hit['_source'];v=s.get('vulnerability',{});p=s.get('package',{});a=s.get('agent',{});host=s.get('host',{}).get('os',{})
    row={'agent_id':clean(a.get('id'),20),'agent':clean(a.get('name'),100),'os':clean(host.get('name'),100),'os_type':clean(host.get('type'),30),
         'cve':clean(v.get('id'),50),'severity':clean(v.get('severity'),30),'score':v.get('score',{}).get('base'),
         'package':clean(p.get('name'),200),'version':clean(p.get('version'),200),'architecture':clean(p.get('architecture'),40),
         'description':clean(v.get('description'),2400),'detected':clean(v.get('detected_at'),60),'under_evaluation':bool(v.get('under_evaluation')),
         'condition':clean(v.get('scanner',{}).get('condition'),400),'reference':clean(v.get('reference'),1000),'cti_reference':clean(v.get('scanner',{}).get('reference'),1000)}
    row['key']=sha(canonical([row[k] for k in ('agent_id','cve','package','version','architecture')]))
    return row

def remediation(row):
    family=row.get('os_type','').lower();package=row['package']
    if family in ('debian','ubuntu'):action=f'Sprawdź poprawkę dla pakietu {package} w repozytorium producenta systemu (apt-cache policy), przygotuj aktualizację pakietu w oknie serwisowym.'
    elif family in ('windows',):action='Sprawdź odpowiadającą poprawkę KB lub aktualizację aplikacji u producenta i zaplanuj instalację oraz ewentualny restart.'
    elif family in ('rhel','centos','rocky','almalinux','fedora'):action=f'Sprawdź erratę producenta i dostępną poprawkę pakietu {package} (dnf updateinfo); zaplanuj aktualizację.'
    else:action=f'Sprawdź biuletyn producenta dla {package} i wersji {row["version"]}; zaplanuj aktualizację do wersji naprawionej.'
    return action+(' Dla jądra Linux sprawdź na hoście uname -r: stary pakiet może być zainstalowany, lecz nieaktywny. Aktywne podatne jądro wymaga aktualizacji właściwego metapakietu i restartu; nieaktualne nieużywane pakiety ocenia się oddzielnie. ' if package.startswith(('linux-image','kernel')) else ' ')+('Warunek przypisania Wazuh: '+row['condition']+'. Granicę wersji potwierdź w biuletynie dystrybucji.' if row.get('condition') else ' Wersja naprawiona nie jest podana w tym odczycie — nie zgaduj numeru.')+' Sprawdź backporty dystrybucji, rzeczywiste użycie i dostępność usługi. Po zmianie odśwież Syscollector i potwierdź zniknięcie wpisu. Brak poprawki: ogranicz ekspozycję zgodnie z biuletynem. Audytor nie instaluje aktualizacji.'

def vulnerabilities(base=BASE,client=None):
    client=client or Indexer(True)
    rows=[vulnerability_record(h) for h in client.scan({'match_all':{}},FIELDS_VULN)]
    try:
        control=subprocess.run(['/var/ossec/bin/agent_control','-l'],capture_output=True,text=True,timeout=10,check=True).stdout
        names={m[0]:m[1].strip() for m in re.findall(r'ID: (\d+), Name: (.*?), IP:',control)}
    except (OSError,subprocess.SubprocessError):names={}
    kev_path=base/'data/references/cisa-kev.json'
    kev={r['cveID']:r for r in read_json(kev_path,12*1024*1024).get('vulnerabilities',[])} if kev_path.exists() else {}
    for r in rows:
        r['agent']=r['agent'] or names.get(r['agent_id'],'')
        r['known_exploited']=r['cve'] in kev
        r['kev_required_action']=clean(kev.get(r['cve'],{}).get('requiredAction'),1000)
    unique={r['key']:r for r in rows};rows=list(unique.values())
    with store.connect(base) as db:
        old=store.get(db,'vulnerability_keys');keys=set(unique);previous=set(old or [])
        new=keys-previous if old is not None else set();resolved=previous-keys
        severities=collections.Counter(r['severity'] for r in rows);hosts=collections.Counter(r['agent'] or r['agent_id'] for r in rows)
        priority=sorted(rows,key=lambda r:(r.get('known_exploited',False),r['severity'].lower()=='critical',r['severity'].lower()=='high',float(r['score'] or 0)),reverse=True)
        top=priority[:100]
        for r in top:r['recommendation']=remediation(r)
        report={'time':now(),'status':'OK','total_package_findings':len(rows),'distinct_cves':len({r['cve'] for r in rows}),
          'hosts':dict(hosts),'severity':dict(severities),'new':len(new),'resolved_since_previous':len(resolved),'initial_baseline':old is None,
          'high_critical_new':sum(unique[k]['severity'].lower() in ('high','critical') for k in new),
          'top':top,'inventory_identity':sha(canonical(sorted(keys))),'kev_package_findings':sum(r['known_exploited'] for r in rows),'inventory_file':'vulnerability-inventory-latest.json.gz','scope':'Pełny stan Wazuh, nie dowód wykorzystania. Zniknięcie wpisu może wynikać także ze zmiany inwentarza/klasyfikacji. PDF: 100 najpilniejszych wpisów; pełny inwentarz w załączniku gzip JSON.'}
        raw=gzip.compress(canonical({'time':report['time'],'findings':rows}),mtime=0)
        atomic(base/'reports/vulnerability-inventory-latest.json.gz',raw,raw=True)
        atomic(base/'reports/vulnerabilities-latest.json',report)
        store.put(db,'vulnerability_keys',sorted(keys))
        store.put(db,'vulnerability_pending_notice',{'new':len(new),'resolved':len(resolved),'high_critical_new':report['high_critical_new']})
        urgent=[unique[k] for k in new if unique[k]['severity'].lower() in ('high','critical')]
        if urgent:
            from telegram_channels import send_alerts
            text=f"WAZUH — NOWE PODATNOŚCI HIGH/CRITICAL\nNowe wpisy pakietów: {len(urgent)}; wszystkie nowe: {len(new)}.\n"+'\n'.join(f"• {r['agent'] or r['agent_id']}: {r['cve']}, {r['severity']}, {r['package']} {r['version']}" for r in urgent[:8])+"\nWpływ zależy od ekspozycji i użycia podatnego komponentu. Sprawdź biuletyn dostawcy i zaplanuj poprawkę; skaner nie potwierdza wykorzystania luki."
            store.notice(db,store.key('urgent-vulnerabilities',sorted(r['key'] for r in urgent)),'VULNERABILITY_ALERT',lambda:send_alerts(text))

        return report

if __name__=='__main__':
    import sys
    result=vulnerabilities() if 'vulnerabilities' in sys.argv else alerts()
    print(json.dumps({k:v for k,v in result.items() if k not in ('latest','top','hosts')}))
