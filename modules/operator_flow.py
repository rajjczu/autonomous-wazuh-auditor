"""Problem briefs and executable proposals are separate operator views."""
import datetime as dt,time
from zoneinfo import ZoneInfo
from auditor_common import BASE,read_json

def report(base,name):
    p=base/'reports'/(name+'.json')
    return read_json(p,16*1024*1024) if p.exists() else {}

def problems(base=BASE,channel='technical'):
    rows=[]
    def add(title,problem,impact,solution):rows.append({'title':title,'problem':problem,'impact':impact,'solution':solution})
    if channel=='technical':
        d=report(base,'decoder-intelligence-latest');groups=d.get('duplicates',[])
        if groups:add('Powielone dekodery',f'{len(groups)} grup identycznych definicji w kilku plikach.','Trudniejsze utrzymanie konfiguracji; nie wykazano podwójnych alertów.', 'Usunąć wyłącznie zbędne kopie po testach. Gotowość do wykonania jest sprawdzana oddzielnie; przy blokadzie zmiana nie trafia do Propozycji.')
        h=report(base,'health-intelligence-latest');checks=h.get('checks',{});mitre=checks.get('mitre',{}).get('detail',{})
        if isinstance(mitre,dict) and mitre.get('warnings'):
            add('Odczyt MITRE przez managera',f"{mitre['warnings']} ostrzeżeń w {mitre.get('window_minutes','?')} minut.",'Alerty mogą nie mieć pełnego mapowania technik; kontrola blokuje zmiany rulesetu.','Zdiagnozować odczyt bazy przez działającego managera, sprawdzić poprawkę w sandboxie i dopiero przygotować przetestowane wdrożenie. Samo pobranie nowej macierzy nie naprawia tego błędu.')
        vt=checks.get('virustotal_stats',{}).get('detail',{})
        if isinstance(vt,dict) and vt.get('pending_events',0)>1000:
            add('Kolejka reputacji plików',f"{vt['pending_events']} zdarzeń, {vt.get('pending_hashes','?')} różnych hashy czeka.",'Wyniki reputacji nowych plików docierają z opóźnieniem.','Sprawdzić limit API, tempo napływu, pamięć podręczną i bezpieczne ograniczenie powtórzeń; nie usuwać oczekujących zadań bez analizy.')
        agents=checks.get('agents',{}).get('detail',{})
        if isinstance(agents,dict):
            bad={k:v for k,v in agents.items() if k not in ('Active','Active/Local') and v}
            if bad:add('Łączność agentów',', '.join(f'{k}: {v}' for k,v in bad.items()),'Możliwa luka w telemetrii tych hostów.','Sprawdzić, czy host powinien działać, a potem usługę agenta i połączenie z managerem.')
        m=report(base,'machine-telemetry-latest')
        if m.get('active_incidents'):add('Przeciążenie zasobów',f"Aktywne: {', '.join(m['active_incidents'])}. CPU {m.get('cpu_percent')}%, iowait {m.get('iowait_percent')}%.",'Opóźnienia analizy i wzrost kolejek.','Sprawdzić /maszyna: procesy, opóźnienie i kolejkę dysku; ograniczyć wskazane zadania po ustaleniu przyczyny.')
        r=report(base,'reference-updates-latest')
        if r and r.get('status')!='OK':add('Niepełne aktualizacje odniesień','Część źródeł nie została pobrana albo nie przeszła walidacji.','Audytor używa ostatnich poprawnych danych, które mogą być nieaktualne.','Sprawdzić dostępność oficjalnego źródła i błąd walidacji; zachować ostatnią poprawną wersję.')
        v=report(base,'vulnerabilities-latest');severity=v.get('severity',{})
        if v.get('total_package_findings'):
            add('Podatności przypisane hostom',f"{v['total_package_findings']} wpisów pakietów, {v.get('distinct_cves')} różnych CVE; Critical {severity.get('Critical',0)}, High {severity.get('High',0)}.",'Ryzyko zależy od konkretnej luki, uruchomionej usługi i ekspozycji; wpis nie dowodzi wykorzystania.','Przejrzeć /podatnosci lub /pdf: najpierw CISA KEV i krytyczne, następnie biuletyn dostawcy, dostępna poprawka i plan aktualizacji hosta. Instalowanie poprawek na hostach nie ma jeszcze automatycznego wykonawcy.')
    else:
        alert=report(base,'security-alerts-latest')
        # A list of recent observations, not a claim that the incident is still active.
        latest=alert.get('latest',[])
        if latest:
            add('Ostatnio wykryte High/Critical',f"W ostatnim odczycie: {alert.get('count',0)} zdarzeń; nowych {alert.get('new_events',0)}. Pomiar {alert.get('time')}.",'Wymagają analizy kontekstu hosta; sam poziom nie potwierdza incydentu.','Sprawdzić zdarzenia w Wazuh Dashboard i potwierdzić lub odrzucić incydent. Audytor nie izoluje hostów samodzielnie.')
        if alert.get('lag_seconds',0)>180:add('Opóźniony odczyt alertów',f"Opóźnienie {alert['lag_seconds']} s.",'Powiadomienia mogą przychodzić później.','Sprawdzić Indexer i pracę modułu; zachować kursor i nadrobić zaległości.')
        noise=report(base,'noise-review-cards-latest')
        for c in noise.get('cards',[])[:8]:
            add('Powtarzalne alerty reguły '+c['rule_id'],f"{c['count']} zdarzeń/{c['window_hours']}h; poziomy {c['levels']}.",'Duży szum może utrudniać zauważenie istotnych zdarzeń. Nie potwierdzono FP.','Potwierdzić nieszkodliwy charakter, zakres pól i testy ujemne. '+('Potomne detekcje High/Critical blokują tłumienie.' if c.get('high_descendants') else 'Dopiero po testach można przedstawić wąski wyjątek jako gotową propozycję.'))
    return rows

def format_problem(row):
    return row['title']+'\nPROBLEM: '+row['problem']+'\nWPŁYW: '+row['impact']+'\nPROPOZYCJA ROZWIĄZANIA: '+row['solution']

def brief(base=BASE,channel='technical'):
    rows=problems(base,channel);stamp=dt.datetime.now(ZoneInfo('Europe/Warsaw')).strftime('%d.%m %H:%M')
    title='WAZUH — '+('PROBLEMY TECHNICZNE' if channel=='technical' else 'PROBLEMY Z ALERTAMI')+' | '+stamp
    return [title,*[format_problem(r) for r in rows], 'Problemy — pełna lista. Propozycje — wyłącznie gotowe zmiany z przyciskiem „Zatwierdź i wykonaj”.'] if rows else [title,'Brak problemów w dostępnych ostatnich odczytach. Nie oznacza to pełnego pokrycia wszystkich zagrożeń.','Problemy — lista ustaleń. Propozycje — gotowe zmiany.']

def details(base=BASE,channel='technical'):return '\n\n'.join(brief(base,channel))
