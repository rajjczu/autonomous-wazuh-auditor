"""Private, factual Polish operator reports. No raw logs, credentials or AI export."""
import json,os,secrets,sqlite3,time,urllib.request,datetime as dt
from zoneinfo import ZoneInfo
from pathlib import Path
from xml.sax.saxutils import escape
from auditor_common import BASE,atomic,canonical,now,read_json,sha

def read(base,name):
    path=base/'reports'/(name+'.json')
    return read_json(path,16*1024*1024) if path.exists() else {}

def sections(base=BASE):
    telemetry=read(base,'machine-telemetry-latest');decoders=read(base,'decoder-intelligence-latest')
    noise=read(base,'noise-review-cards-latest');vuln=read(base,'vulnerabilities-latest');ref=read(base,'reference-updates-latest')
    sections=[('Sprawozdanie techniczne Wazuh Auditor',f'Wygenerowano: {now()}. Raport prywatny. Źródła są odczytywane lokalnie; daty pomiarów poniżej. Wykrycie problemu i zgoda nie oznaczają wdrożenia.')]
    from machine_telemetry import describe
    def when(value):
        try:
            v=dt.datetime.fromtimestamp(value,dt.timezone.utc) if isinstance(value,(int,float)) else dt.datetime.fromisoformat(value)
            return v.astimezone(ZoneInfo('Europe/Warsaw')).strftime('%d.%m.%Y %H:%M:%S')+' (Polska)'
        except (ValueError,TypeError):return 'brak daty'
    if telemetry:
        h=telemetry.get('history_12h',{});active=telemetry.get('active_incidents',[])
        sections.append(('Maszyna — liczby i obciążenie',f"Pomiar: {when(telemetry.get('time'))}.\n"+describe(telemetry)+f"\nHistoria z ostatnich 12h: {h.get('samples',0)} próbek; szczyt CPU {h.get('cpu_peak','?')}%, szczyt iowait {h.get('iowait_peak','?')}%. Zebrany okres: {h.get('coverage_seconds',0)} s. To próbki; przerwy resetują czas utrzymywania się problemu.\nAktywne alarmy zasobów: {', '.join(active) or 'brak'}.\nProgi: CPU 95% przez 5 min; iowait 95% przez 10 min; dysk zajęty w 98% oraz opóźnienie co najmniej 100 ms lub kolejka 4 przez 10 min. RAM dostępny poniżej 5% przez 5 min; zajętość miejsca 95% przez 5 min."))
    else:sections.append(('Maszyna','Brak odczytu nowego modułu; nie oznacza poprawnego stanu.'))
    health=read(base,'health-intelligence-latest');checks=health.get('checks',{})
    vt=checks.get('virustotal_stats',{}).get('detail',{});mitre=checks.get('mitre',{}).get('detail',{})
    sections.append(('Kolejka VirusTotal',f"Pomiar: {when(health.get('time'))}. Zdarzenia oczekujące: {vt.get('pending_events','?')}; różne hashe: {vt.get('pending_hashes','?')}. Zapytania w ostatnich 60 s: {vt.get('requests_60s','?')}; w 24h: {vt.get('requests_24h','?')}. Ważne wpisy pamięci podręcznej: {vt.get('cache_entries_valid','?')}. Kolejka może wynikać z limitu zewnętrznego API; nie jest sama w sobie dowodem awarii."))
    sections.append(('Manager i agenci',f"Ostrzeżenia o odczycie MITRE przez managera: {mitre.get('warnings','?')} w oknie {mitre.get('window_minutes','?')} min. Wymienione techniki: {', '.join(mitre.get('techniques',[]))}. Baza plikowa może zawierać techniki pomimo błędu w działającym managerze.\nStany połączeń agentów: "+'; '.join(f"{k}: {v}" for k,v in checks.get('agents',{}).get('detail',{}).items())))
    try:
        with sqlite3.connect((base/'database/approvals.db').as_uri()+'?mode=ro',uri=True,timeout=2) as db:
            decisions=db.execute("SELECT candidate_id,status,decision_time,expires FROM approvals WHERE decision_time IS NOT NULL ORDER BY decision_time DESC LIMIT 5").fetchall()
            releases=db.execute("SELECT candidate_id,status,error_code,finished FROM production_requests ORDER BY updated DESC LIMIT 5").fetchall()
        decision_text='\n'.join(f'{cid}: {status}; zapisano {when(decision)}; termin do {when(expires)}.' for cid,status,decision,expires in decisions)
        release_text='\n'.join(f'{cid}: {status}; powód {error or "brak"}; zakończono {when(finished)}.' for cid,status,error,finished in releases)
        sections.append(('Zgoda a wykonanie',decision_text+'\nZlecenia wykonawcze:\n'+(release_text or 'Brak')+'\nHistoria zawiera też dawne akceptacje koncepcji, które nie uruchamiały wykonania. Obecnie „Problemy” pokazują wszystkie ustalenia, a „Propozycje” tylko gotowe zmiany. Jeden przycisk „Zatwierdź i wykonaj” uruchamia automatyczne wykonanie. Wygasła zgoda nie jest używana ponownie.'))
    except (sqlite3.Error,OSError):sections.append(('Zgoda a wykonanie','Nie udało się odczytać historii decyzji.'))
    preflight=read(base,'production-workflow-preflight-latest')
    sections.append(('Blokady wykonania',f"Gotowość: {preflight.get('readiness','brak')}; błędy odczytu MITRE: {preflight.get('mitre_blocker','nieustalone')}; data {when(preflight.get('time'))}. Kontrole nie są omijane. Zaakceptowanie propozycji nie dowodzi usunięcia duplikatów."))
    groups=decoders.get('duplicates',[])
    sections.append(('Powielone definicje dekoderów',f"Inwentaryzacja: {decoders.get('time')}. Grupy identycznych definicji: {len(groups)}. Definicje razem: {len(decoders.get('definitions',[]))}. To powielenie konfiguracji; nie dowód podwójnych alertów.\nPlan: usunąć wyłącznie zbędną kopię po porównaniu kanonicznej treści, zachować drugą; wykonać testy przed/po, regresje i rollback w sandboxie. Produkcja wymaga zgody i spełnienia kontroli."))
    for i,g in enumerate(groups,1):
        rows=g['definitions']
        sections.append((f"Dekoder {i}: {rows[0].get('name')}",f"SHA-256 definicji: {g['sha256']}\nWięcej niż jedna kopia w plikach ładowanych: {g.get('both_loaded')}.\n"+'\n'.join(f"Plik: {r['file']}; indeks bloku: {r['index']}; parent: {r.get('parent')}; pola: {', '.join(r.get('fields',[]))}" for r in rows)))
    try:
        with sqlite3.connect((base/'database/approvals.db').as_uri()+'?mode=ro',uri=True,timeout=2) as db:
            decisions=db.execute("SELECT candidate_id,status,decision_time,expires FROM approvals WHERE status IN ('APPROVED','CONSUMED','REJECTED','DEFERRED') ORDER BY updated DESC LIMIT 5").fetchall()
        sections.append(('Zgody — zapisane decyzje','\n'.join(f'Wersja {cid}; stan {status}; zapis {decision}; ważność do {expires}; '+('termin minął' if expires<time.time() else 'termin nie minął') for cid,status,decision,expires in decisions)+'\nWygasła akceptacja jest historią decyzji; nie upoważnia teraz do wdrożenia.'))
    except sqlite3.Error:sections.append(('Zgody','Nie udało się odczytać bazy decyzji.'))
    pre=read(base,'production-workflow-preflight-latest')
    sections.append(('Wykonanie na produkcji',f"Ostatnia kontrola: {pre.get('time')}; gotowość: {pre.get('readiness','UNKNOWN')}; blokada MITRE: {pre.get('mitre_blocker')}. Baza plikowa MITRE istnieje, lecz to nie dowodzi poprawnego mapowania w działającym managerze. Kontrola nie jest omijana. /decyzja pokazuje zlecenia. W bocie obsługi „Propozycje” pokazują wyłącznie gotowe zmiany. Jeden przycisk „Zatwierdź i wykonaj” zapisuje zgodę i uruchamia kolejkę wykonawczą; kolejna komenda nie jest potrzebna."))
    sections.append(('Analiza powtarzalnych alertów',f"Analiza: {noise.get('time')}; źródło: {noise.get('source_time')}. Kandydaci: {len(noise.get('cards',[]))}. Duża liczba nie dowodzi FP. Nie zmieniono reguł produkcyjnych."))
    for c in noise.get('cards',[]):
        sections.append(('Karta przeglądu FP — reguła '+c['rule_id'],f"Liczba: {c['count']}/{c['window_hours']}h; poziomy: {c['levels']}; hosty: {c['hosts']}; status: {c['status']}.\nPlik i reguła: {c['rule']}\nPotomkowie: {c['descendants']}; high/critical: {c['high_descendants']}.\nPropozycja: {c['proposed_action']}\nZakres wyjątku: "+'; '.join(c['required_scope'])+'\nTesty FP: '+'; '.join(c['positive_tests'])+'\nTesty zachowania detekcji: '+'; '.join(c['negative_tests'])+'\nBrakujące dowody: '+'; '.join(c['missing_evidence'])+'\nXML: '+c['xml_status']))
    sections.append(('Aktualność danych referencyjnych',f"Kontrola {ref.get('time')}; stan {ref.get('status','UNKNOWN')}.\n"+'\n'.join(f"{k}: {v}" for k,v in ref.get('sources',{}).items())+'\nAktualizacja dotyczy danych audytora. Natywny feed CTI Wazuh działa oddzielnie; jego ustawienia nie są tu zmieniane.'))
    sections.append(('Podatności — co obejmuje raport',f"Pomiar: {vuln.get('time')}; stan: {vuln.get('status','UNKNOWN')}. Wpisy pakietów: {vuln.get('total_package_findings')}; różne CVE: {vuln.get('distinct_cves')}; poziomy: {vuln.get('severity')}.\nHosty: {vuln.get('hosts')}.\nNowe: {vuln.get('new')}; obecnie niewidoczne: {vuln.get('resolved_since_previous')}.\n{vuln.get('scope','Brak pełnego odczytu')}"))
    for card in vuln.get('vulnerability_cards',[]):
        sections.append(('Podatności — wyjaśnienie '+card['cve'],card['text']))
    for r in vuln.get('top',[]):
        sections.append((f"{r['cve']} — {r['severity']} — host {r['agent'] or r['agent_id']}",f"System: {r['os']}; pakiet: {r['package']}; wersja: {r['version']}; architektura: {r['architecture']}; CVSS: {r['score']}.\nOpis źródłowy dostawcy: {r['description']}\nCo zrobić: {r['recommendation']}\nCISA KEV — znane wykorzystanie: {r.get('known_exploited',False)}; zalecenie źródłowe: {r.get('kev_required_action','brak')}\nWarunek przypisania Wazuh: {r['condition']}.\nBiuletyn: {r['reference']}\nWazuh CTI: {r['cti_reference']}"))
    return sections

def render(path,items):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,KeepTogether
    fonts=Path('/usr/share/fonts/truetype/dejavu')
    if not (fonts/'DejaVuSans.ttf').exists():raise ValueError('UNICODE_PDF_FONT_REQUIRED')
    pdfmetrics.registerFont(TTFont('Auditor',str(fonts/'DejaVuSans.ttf')))
    pdfmetrics.registerFont(TTFont('AuditorBold',str(fonts/'DejaVuSans-Bold.ttf')))
    styles=getSampleStyleSheet();body=ParagraphStyle('AuditorBody',fontName='Auditor',fontSize=9,leading=14,spaceAfter=7,wordWrap='CJK')
    heading=ParagraphStyle('AuditorHeading',fontName='AuditorBold',fontSize=12,leading=17,spaceBefore=15,spaceAfter=7,textColor=colors.HexColor('#15405c'),keepWithNext=True)
    story=[]
    for title,text in items:
        story.append(Paragraph(escape(title),heading))
        for line in str(text).splitlines():story.append(Paragraph(escape(line) or ' ',body))
    def footer(canvas,doc):
        canvas.setFont('Auditor',8);canvas.setFillColor(colors.grey)
        canvas.drawString(38,24,'Wazuh Auditor | Raport prywatny | '+str(doc.page))
    SimpleDocTemplate(str(path),pagesize=A4,leftMargin=38,rightMargin=38,topMargin=35,bottomMargin=42,title='Wazuh Auditor — raport techniczny',author='Wazuh Auditor').build(story,onFirstPage=footer,onLaterPages=footer)
    os.chmod(path,0o600)

def build(base=BASE,kind='technical'):
    if kind not in ('technical','vulnerabilities'):raise ValueError('REPORT_KIND')
    all_items=sections(base)
    vuln_items=[row for row in all_items if row[0].startswith(('Podatności','CVE-'))]
    items=([('Wazuh — podatności hostów','Raport informacyjny. Przypisanie przez skaner nie dowodzi wykorzystania luki.')]+vuln_items) if kind=='vulnerabilities' else [row for row in all_items if row not in vuln_items]
    name='vulnerability-latest.pdf' if kind=='vulnerabilities' else 'technical-latest.pdf'
    folder=base/'reports';folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    temporary=folder/('.report-'+secrets.token_hex(8)+'.pdf')
    try:render(temporary,items);os.replace(temporary,folder/name)
    finally:temporary.unlink(missing_ok=True)
    meta={'time':now(),'status':'READY','file':name,'sha256':sha((folder/name).read_bytes()),'sections':len(items)}
    atomic(folder/('vulnerability-report-latest.json' if kind=='vulnerabilities' else 'technical-report-latest.json'),meta);return meta

def send_document(name,base=BASE):
    if name not in ('technical-latest.pdf','vulnerability-latest.pdf','vulnerability-inventory-latest.json.gz'):raise ValueError('DOCUMENT_NOT_ALLOWED')
    path=base/'reports'/name
    if path.is_symlink() or path.resolve().parent!=(base/'reports').resolve():raise ValueError('UNSAFE_DOCUMENT')
    raw=path.read_bytes()
    if not 1<=len(raw)<=45*1024*1024:raise ValueError('DOCUMENT_SIZE')
    cfg=read_json('/etc/wazuh-auditor/telegram.json',16384)
    if name!='technical-latest.pdf':
        from approval_engine import security_token,policy
        cfg={'bot_token':security_token(),'chat_id':policy()['chat_id']}
    boundary='Auditor'+secrets.token_hex(16)
    parts=[f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{cfg["chat_id"]}\r\n'.encode(),
           f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),raw,f'\r\n--{boundary}--\r\n'.encode()]
    req=urllib.request.Request('https://api.telegram.org/bot'+cfg['bot_token']+'/sendDocument',data=b''.join(parts),headers={'Content-Type':'multipart/form-data; boundary='+boundary},method='POST')
    from alert_intelligence import NoRedirect
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=60) as response:result=json.load(response)
    except Exception:raise RuntimeError('DOCUMENT_SEND_UNCERTAIN') from None
    if result.get('ok') is not True or result.get('result',{}).get('chat',{}).get('id')!=int(cfg['chat_id']):raise RuntimeError('DOCUMENT_NOT_CONFIRMED')
    return {'status':'SENT','file':name,'message_id':result['result']['message_id'],'sha256':sha(raw)}

if __name__=='__main__':print(json.dumps(build()))
