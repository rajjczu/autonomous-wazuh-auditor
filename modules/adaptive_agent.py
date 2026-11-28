"""Persistent adaptive investigation: model plans, fixed tools execute, Wazuh tests verify."""
import argparse,collections,datetime as dt,json,re,sqlite3,subprocess,time
from pathlib import Path
from auditor_common import BASE,atomic,canonical,locked,now,read_json,sha
from adaptive_protocol import parse_action
from adaptive_models import PublicPlanner
import adaptive_research as research
import adaptive_xml as xml

TERMINAL={'READY','OBSERVATION_ONLY','EVIDENCE_NEEDED','ADVISORY_READY'}
REPORT_LIMITS={'health-intelligence-latest':2*1024*1024,'machine-telemetry-latest':4*1024*1024,'production-workflow-preflight-latest':128*1024}


def planner_revision():
 return sha(canonical({name:sha(Path(__file__).with_name(name).read_bytes()) for name in ('adaptive_models.py','adaptive_protocol.py','adaptive_research.py','adaptive_xml.py')}))


def settings(base=BASE):
 path=Path('/etc/wazuh-auditor/adaptive.json') if base==BASE else base/'config/adaptive.json'
 if not path.exists():return {'enabled':False,'steps':3,'hourly_calls':18}
 cfg=read_json(path,16384)
 return {'enabled':cfg.get('enabled') is True,'steps':min(8,max(1,int(cfg.get('steps',3)))),'hourly_calls':min(18,max(1,int(cfg.get('hourly_calls',18))))}


def enabled(base=BASE):return settings(base)['enabled']


def report(base,name):
 p=base/'reports'/(name+'.json')
 return read_json(p,REPORT_LIMITS.get(name,16*1024*1024)) if p.exists() else {}


def connect(base=BASE):
 p=base/'database/adaptive.db';p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 if p.is_symlink():raise ValueError('ADAPTIVE_DATABASE_SYMLINK')
 db=sqlite3.connect(p,timeout=15);db.row_factory=sqlite3.Row;p.chmod(0o600)
 db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
 db.executescript('''CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,task_id TEXT NOT NULL,domain TEXT NOT NULL,priority TEXT NOT NULL,fingerprint TEXT NOT NULL,status TEXT NOT NULL,created REAL NOT NULL,updated REAL NOT NULL,next_run REAL NOT NULL DEFAULT 0,attempts INTEGER NOT NULL DEFAULT 0,state TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,case_id TEXT NOT NULL,time REAL NOT NULL,stage TEXT NOT NULL,code TEXT NOT NULL,detail TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS calls(time REAL NOT NULL,case_id TEXT NOT NULL,kind TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS case_scheduling ON cases(status,next_run,updated);''')
 return db


def classify(task):
 text=(task.get('id','')+' '+task.get('next_action','')).casefold()
 for pattern,domain in [(r'decoder|dekoder','decoder_integrity'),(r'mitre|att.ck','mitre_mapping'),(r'virustotal|vt:|reputation','reputation_queue'),(r'agent|connect','agent_connectivity'),(r'iowait|memory|disk|cpu|resource','resource_pressure'),(r'cve|vulnerab|podatno','vulnerability'),(r'telemetry|channel|powershell|defender','telemetry'),(r'rule|noise|suppression|regu','rule_integrity')]:
  if re.search(pattern,text):return domain
 return 'unknown'


def finding_fingerprint(task,normalize_numbers=True):
 evidence=task.get('evidence',{})
 if isinstance(evidence,str):
  try:evidence=json.loads(evidence)
  except ValueError:evidence={'unparsed':True}
 def stable(value):
  if isinstance(value,dict):return {k:stable(v) for k,v in value.items() if not re.search(r'time|timestamp|count|age|epoch|last_seen|percent|pending|rate|load|sample|requests|cache|free|used|peak',k,re.I)}
  if isinstance(value,list):return [stable(v) for v in value[:100]]
  # Counters with producer-specific names must not restart the investigation each poll.
  if normalize_numbers and isinstance(value,(int,float)) and not isinstance(value,bool):return None
  return value
 return sha(canonical({'task':task['id'],'domain':classify(task),'structure':stable(evidence)}))


def collect_tasks(base=BASE):
 path=base/'database/tasks.db';tasks=[]
 if path.exists():
  with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=10) as db:
   db.row_factory=sqlite3.Row;tasks=[dict(r) for r in db.execute("SELECT id,priority,last_seen,evidence,next_action FROM tasks WHERE status='OPEN' AND present=1 ORDER BY priority,id LIMIT 100")]
 # Vulnerabilities and new monitoring modules are not all present in the legacy decision queue.
 v=report(base,'vulnerabilities-latest');seen=set()
 from vulnerability_explanations import NOTES
 for row in v.get('top',[]):
  cve=row.get('cve')
  if cve in NOTES:continue
  if cve in seen or not re.fullmatch(r'CVE-\d{4}-\d{4,}',str(cve)):continue
  seen.add(cve)
  tasks.append({'id':'vulnerability:'+cve,'priority':'P1' if row.get('known_exploited') else 'P2','last_seen':v.get('time'),
   'evidence':{'cve':cve,'package_family':row.get('package_type',''),'severity':row.get('severity'),'condition':row.get('condition')},'next_action':'Research public vendor remediation and determine required host verification.'})
  if len(seen)>=3:break
 return tasks


def ingest(db,tasks,current=None):
 current=current or time.time()
 present={task['id'] for task in tasks}
 for row in db.execute("SELECT id,task_id FROM cases WHERE status NOT IN ('READY','SUPERSEDED','RUNNING_TOOL','RECOVERY_REVIEW')").fetchall():
  if row['task_id'] not in present:
   with db:db.execute("UPDATE cases SET status='NOT_OBSERVED',updated=? WHERE id=?",(current,row['id']))
 for task in tasks:
  try:
   age=current-dt.datetime.fromisoformat(task['last_seen']).timestamp()
   if not -60<=age<=4*3600:continue
  except (ValueError,KeyError,TypeError):continue
  fingerprint=finding_fingerprint(task);legacy=finding_fingerprint(task,False);cid='case-'+sha(canonical([task['id'],fingerprint]))[:24]
  # Migrate the counter-normalization schema without losing a prepared candidate or history.
  old=db.execute("SELECT id FROM cases WHERE task_id=? AND fingerprint IN (?,?) AND status NOT IN ('SUPERSEDED') ORDER BY CASE WHEN status IN ('READY','WAITING_RESOURCES') THEN 0 ELSE 1 END,created LIMIT 1",(task['id'],fingerprint,legacy)).fetchone()
  if old:
   cid=old['id']
   with db:db.execute('UPDATE cases SET fingerprint=? WHERE id=?',(fingerprint,cid))
  domain=classify(task);state={'task_id':task['id'],'problem':{'domain':domain},'observations':[],'sources':[],'refs':{},'candidate_refs':{},'performed':[],'last_observed':current,'failures':[],'ready_candidate':None,'planner_revision':planner_revision()}
  if task['id'].startswith('vulnerability:'):state['problem']['cve']=task['id'].split(':',1)[1]
  with db:
   # A fresh observation does not erase a failed hypothesis or a decision history.
   db.execute('INSERT OR IGNORE INTO cases VALUES(?,?,?,?,?,?,?,?,?,?,?)',(cid,task['id'],domain,task.get('priority','P3'),fingerprint,'DISCOVERED',current,current,0,0,json.dumps(state)))
   existing=json.loads(db.execute('SELECT state FROM cases WHERE id=?',(cid,)).fetchone()[0]);existing['last_observed']=current
   status=db.execute('SELECT status FROM cases WHERE id=?',(cid,)).fetchone()[0]
   if existing.get('planner_revision')!=state['planner_revision'] and status not in ('RUNNING_TOOL','RECOVERY_REVIEW','READY'):
    # Previous intents/results remain in the append-only event history. New tool semantics need new observations.
    db.execute('INSERT INTO events(case_id,time,stage,code,detail) VALUES(?,?,?,?,?)',(cid,current,'revision','PLANNER_UPDATED','{}'))
    existing=state;db.execute("UPDATE cases SET status='REBASE_REQUIRED',next_run=0,updated=? WHERE id=?",(current,cid))
   db.execute('UPDATE cases SET state=? WHERE id=?',(json.dumps(existing,ensure_ascii=False),cid))
   db.execute("UPDATE cases SET priority=?,status=CASE WHEN status='NOT_OBSERVED' THEN 'INVESTIGATING' ELSE status END WHERE id=?",(task.get('priority','P3'),cid))
   db.execute("UPDATE cases SET status='SUPERSEDED',updated=? WHERE task_id=? AND id!=? AND status NOT IN ('READY','SUPERSEDED')",(current,task['id'],cid))
 return len(tasks)


def event(db,cid,stage,code,detail=None):
 with db:db.execute('INSERT INTO events(case_id,time,stage,code,detail) VALUES(?,?,?,?,?)',(cid,time.time(),stage,code,json.dumps(detail or {},ensure_ascii=False)))


def save(db,cid,state,status,next_run=0):
 with db:db.execute('UPDATE cases SET state=?,status=?,updated=?,next_run=? WHERE id=?',(json.dumps(state,ensure_ascii=False),status,time.time(),next_run,cid))


def runtime(base=BASE):
 health=report(base,'health-intelligence-latest');machine=report(base,'machine-telemetry-latest');preflight=report(base,'production-workflow-preflight-latest')
 checks=health.get('checks',{});summary={k:v.get('status','UNKNOWN') for k,v in checks.items()}
 observations={'health_time':health.get('time'),'services':{k:v for k,v in summary.items() if k in ('wazuh-manager','wazuh-indexer','wazuh-dashboard','filebeat')},
  'mitre':checks.get('mitre'),'agents':checks.get('agents'),'virustotal_stats':checks.get('virustotal_stats'),
  'resources':{k:machine.get(k) for k in ('time','cpu_percent','iowait_percent','memory_available_percent','active_incidents')},'readiness':preflight.get('readiness'),'readiness_time':preflight.get('time')}
 codes=[]
 if any(s not in ('OK','ACTIVE') for s in observations['services'].values()):codes.append('SERVICE_NOT_HEALTHY')
 if checks.get('mitre',{}).get('detail',{}).get('warnings'):codes.append('MITRE_RUNTIME_WARNING')
 if machine.get('active_incidents'):codes.append('SUSTAINED_RESOURCE_PRESSURE')
 if checks.get('virustotal_stats',{}).get('detail',{}).get('pending_events',0)>1000:codes.append('REPUTATION_BACKLOG')
 if not codes:codes.append('NO_CURRENT_RUNTIME_WARNING')
 return {'private':observations,'diagnosis_codes':codes}


class Tools:
 def __init__(self,base=BASE,root=Path('/var/ossec'),planner=None):self.base=base;self.root=root;self.planner=planner
 def execute(self,action,state):
  name=action['tool'];args=action['args']
  if name=='inspect_runtime':
   result=runtime(self.base);state['runtime']=result['private']
   return {'public_status':'RUNTIME_INSPECTED','public_result':{'diagnosis_codes':result['diagnosis_codes']},'private_result':result['private']}
  if name in ('inspect_decoders','inspect_rules'):
   refs=xml.file_references(self.root);state['refs']=refs
   result=(xml.inspect_decoders if name=='inspect_decoders' else xml.inspect_rules)(refs,self.root,self.base)
   facts=[]
   if result.get('duplicate_definitions',0)>0:facts.append('EXACT_DUPLICATE_DEFINITIONS')
   if result.get('counts',{}).get('revoked_references',0)>0:facts.append('OFFICIAL_REVOKED_TECHNIQUE_REFERENCES')
   return {'public_status':result['status'],'public_result':{'operations':result.get('operations',[]),'diagnosis_codes':facts},'private_result':{k:v for k,v in result.items() if k!='operations'}}
  if name=='search_public':
   result=research.search(args['query'],self.base)
   existing={s['id']:s for s in state['sources']}
   for s in result['sources']:existing[s['id']]=s
   state['sources']=list(existing.values())[-6:]
   return {'public_status':'SOURCES_FOUND' if result['sources'] else 'SOURCE_UNAVAILABLE','public_result':{'source_ids':[s['id'] for s in result['sources']]},'private_result':{'query':result['query'],'failures':result['failures']}}
  if name=='prepare_xml':
   if not state['sources']:raise ValueError('RESEARCH_REQUIRED_BEFORE_CHANGE')
   if not action['citations'] or not set(action['citations'])<={s['id'] for s in state['sources']}:raise ValueError('PREPARE_REQUIRES_CITED_SOURCES')
   if not any(r['tool'] in ('inspect_decoders','inspect_rules') for r in state['observations']):raise ValueError('LOCAL_INSPECTION_REQUIRED')
   review=self.planner.review(action,state['sources'],action['model'])
   state['last_review']=review
   if review['verdict']!='AGREE':raise ValueError('INDEPENDENT_REVIEW_DISAGREEMENT')
   candidate=xml.compile_candidate(action,state['refs'],state['sources'],review,state['task_id'],self.base,self.root)
   ref='C'+str(len(state['candidate_refs'])+1);state['candidate_refs'][ref]=candidate['id']
   return {'public_status':'CANDIDATE_PREPARED','public_result':{'candidate_ref':ref},'private_result':candidate}
  if name=='test_candidate':
   cid=state['candidate_refs'].get(args['candidate_ref'])
   if not cid:raise ValueError('UNKNOWN_PREPARED_CANDIDATE')
   if not self.base.joinpath('proposals/candidates',cid,'manifest.json').is_file():raise ValueError('CANDIDATE_MISSING')
   from effectiveness_monitor import resources
   sample=resources(delay=1)
   if sample['iowait_percent']>30 or sample['memory_available_percent']<10:raise ValueError('LAB_TEST_DEFERRED_RESOURCE_PRESSURE')
   with connect(self.base) as budget:
    if budget.execute("SELECT COUNT(*) FROM events WHERE stage='lab_reservation' AND time>?",(time.time()-86400,)).fetchone()[0]>=3:raise ValueError('LAB_DAILY_BUDGET')
    event(budget,state['case_id'],'lab_reservation',cid)
   # The sync and test implementations independently verify sandbox identity, locks and rollback.
   synced=subprocess.run(['python3',str(self.base/'modules/lab_sync.py'),'sync'],capture_output=True,text=True,timeout=600)
   if synced.returncode:raise RuntimeError('LAB_SYNC_FAILED')
   from candidate_test_engine import run
   result=run(cid,self.base,activate=True)
   passed=result.get('status')=='TESTED_PENDING_HUMAN_REVIEW' and result.get('rollback_verified') is True
   if passed:state['ready_candidate']=cid
   return {'public_status':'TESTS_PASSED' if passed else 'TESTS_FAILED','public_result':{'candidate_ref':args['candidate_ref']},'private_result':{k:result.get(k) for k in ('id','status','rollback_verified','error','rollback_error','finished')}}
  if name=='publish_vulnerability_guidance':
   if args['cve']!=state['problem'].get('cve'):raise ValueError('CVE_GUIDANCE_SCOPE_MISMATCH')
   if not any(s.get('cve_id')==args['cve'] and s.get('cve_state')=='PUBLISHED' for s in state['sources']):raise ValueError('PUBLISHED_CVE_RECORD_REQUIRED')
   if not action['citations'] or not set(action['citations'])<={s['id'] for s in state['sources']}:raise ValueError('CVE_GUIDANCE_SOURCE_REQUIRED')
   for key in ('meaning','exposure_check','remediation'):
    if re.search(r'`|\$\(|(?:curl|wget)\s+\S+|rm\s+-|powershell\s+-|-----BEGIN|AIza|ghp_',args[key],re.I):raise ValueError('CVE_GUIDANCE_MUST_BE_PROSE')
   review=self.planner.review(action,state['sources'],action['model'])
   if review['verdict']!='AGREE':raise ValueError('INDEPENDENT_REVIEW_DISAGREEMENT')
   note={'cve':args['cve'],'meaning':args['meaning'],'exposure_check':args['exposure_check'],'remediation':args['remediation'],'time':now(),'primary_model':action['model'],'review':review,'sources':[{k:s[k] for k in ('id','url','sha256')} for s in state['sources']]}
   atomic(self.base/'data/public-cve-notes'/(args['cve']+'.json'),note)
   state['needs']='Przygotowano opis podatności i zalecenia na podstawie publicznych źródeł. Weryfikacja hostów i instalacja poprawki wymagają oddzielnego wykonawcy oraz testów dla danego środowiska.'
   return {'public_status':'GUIDANCE_PUBLISHED','public_result':{},'private_result':{'cve':args['cve'],'reviewer_model':review['model']}}
  if name=='finish':return {'public_status':'OK','public_result':{},'private_result':args}
  raise ValueError('TOOL_NOT_ALLOWED')


def ready_verified(state,base):
 cid=state.get('ready_candidate')
 if not cid:return False
 try:
  import approval_engine
  _,manifest,r=approval_engine.checked_candidate(base,cid)
  return r.get('rollback_verified') is True
 except (OSError,ValueError,RuntimeError,KeyError):return False


def renew_advisories(db,base,current):
 from vulnerability_explanations import cached_note
 for row in db.execute("SELECT id,state FROM cases WHERE status='ADVISORY_READY'").fetchall():
  state=json.loads(row['state'])
  if cached_note({'cve':state['problem'].get('cve')},base):continue
  state.update(observations=[],sources=[],refs={},candidate_refs={},performed=[],failures=[],ready_candidate=None)
  state['needs']='Publiczny opis podatności wymaga odświeżenia; agent ponownie sprawdzi źródła i niezależną ocenę.'
  event(db,row['id'],'renewal','CVE_GUIDANCE_EXPIRED')
  save(db,row['id'],state,'RESEARCH_REQUIRED',current)


def deferred_test(state):
 if not state.get('observations'):return None
 last=state['observations'][-1]
 if last.get('tool')!='test_candidate' or last.get('private_result',{}).get('code') not in ('LAB_TEST_DEFERRED_RESOURCE_PRESSURE','LAB_DAILY_BUDGET'):return None
 if last.get('args',{}).get('candidate_ref') not in state.get('candidate_refs',{}):return None
 return {'tool':'test_candidate','args':last['args'],'hypothesis':'Ponawiam wcześniej zaplanowany test; narzędzie ponownie sprawdzi zasoby, limit, stan bazowy i odtworzenie.','citations':[]}


def advance(db,row,planner,tools,base=BASE,max_steps=3,max_calls=4):
 state=json.loads(row['state']);cid=row['id'];state['case_id']=cid;status='INVESTIGATING';calls=0;seen=set(state.get('performed',[]))
 retry=deferred_test(state) if row['status']=='WAITING_RESOURCES' else None
 for _ in range(max_steps):
  if len(state['observations'])>=16:
   state['needs']='Limit eksperymentów osiągnięty; potrzebne nowe dowody lub nowa zdolność wykonawcza.';status='EVIDENCE_NEEDED';break
  if calls>=max_calls and not retry:break
  try:
   if retry:
    action,model=retry,'PERSISTED_PLAN';retry=None
   else:
    with db:db.execute('INSERT INTO calls VALUES(?,?,?)',(time.time(),cid,'plan'))
    calls+=1
    action,model=planner.choose(state['problem'],state['observations'],state['sources'],state['failures'][-1] if state['failures'] else None)
   action=parse_action(json.dumps(action));action['model']=model
  except Exception as error:
   code=str(error) if re.fullmatch('[A-Z][A-Z0-9_]{1,120}',str(error)) else type(error).__name__
   if isinstance(error,ValueError):
    state['failures'].append('INVALID_ACTION');state['observations'].append({'tool':'planner','public_status':'INVALID_ACTION','public_result':{}});event(db,cid,'planner',code);continue
   state['failures'].append('MODEL_UNAVAILABLE');event(db,cid,'planner',code);status='WAITING_MODEL';break
  if action['tool']=='search_public':action['args']['query']=' '.join(research.public_query(action['args']['query']))
  identity=sha(canonical({'tool':action['tool'],'args':action['args']}))
  if identity in seen:
   state['failures'].append('REPEATED_ACTION');state['observations'].append({'tool':action['tool'],'public_status':'REPEATED_ACTION','public_result':{}});event(db,cid,'planner','REPEATED_ACTION');continue
  seen.add(identity);state['performed']=sorted(seen)
  # Durably record intent before any network/sandbox operation.
  event(db,cid,'intent',action['tool'],{'args':action['args'],'model':model,'hypothesis':action['hypothesis'][:1000]})
  save(db,cid,state,'RUNNING_TOOL',time.time()+900)
  try:
   if action['tool'] in ('prepare_xml','publish_vulnerability_guidance'):
    if calls>=max_calls:state['performed'].remove(identity);status='INVESTIGATING';break
    with db:db.execute('INSERT INTO calls VALUES(?,?,?)',(time.time(),cid,'independent_review'))
    calls+=1
   result=tools.execute(action,state)
  except Exception as error:
   code=str(error) if re.fullmatch('[A-Z][A-Z0-9_]{1,120}',str(error)) else type(error).__name__
   failure_kind='BASELINE_CHANGED' if code in ('LOCAL_SOURCE_CHANGED','REFERENCE_CHANGED','PRODUCTION_BASELINE_CHANGED') else 'REVIEW_DISAGREEMENT' if code=='INDEPENDENT_REVIEW_DISAGREEMENT' else 'NO_RELEVANT_TEST_COVERAGE' if code=='NO_RELEVANT_TEST_COVERAGE' else 'RESOURCES_UNAVAILABLE' if code=='LAB_TEST_DEFERRED_RESOURCE_PRESSURE' else 'OPERATION_NOT_APPLICABLE'
   result={'public_status':'EVIDENCE_NEEDED','public_result':{'failure_kind':failure_kind},'private_result':{'code':code}}
   state['failures'].append('EVIDENCE_NEEDED');event(db,cid,'tool_failure',code)
   if code.startswith('AI_') or isinstance(error,BlockingIOError):
    state['failures'].append('MODEL_UNAVAILABLE');state['performed'].remove(identity);seen.remove(identity);status='WAITING_MODEL'
   if code in ('LAB_TEST_DEFERRED_RESOURCE_PRESSURE','LAB_SYNC_FAILED','LAB_DAILY_BUDGET'):
    # A deferred test is not a disproven experiment. Permit it again after backoff.
    state['performed'].remove(identity);seen.remove(identity)
   if code in ('LAB_TEST_DEFERRED_RESOURCE_PRESSURE','LAB_DAILY_BUDGET'):
    status='WAITING_RESOURCES';state['needs']='Test odłożony: '+('chwilowe obciążenie maszyny przekracza warunki testu.' if code=='LAB_TEST_DEFERRED_RESOURCE_PRESSURE' else 'wykorzystano dzienny limit testów sandboxa.')
  observation={'tool':action['tool'],'args':action['args'],**result}
  if status=='WAITING_RESOURCES' and deferred_test(state):state['observations'][-1]=observation
  else:state['observations'].append(observation)
  event(db,cid,'result',result['public_status'],result.get('private_result'))
  failure_code=result.get('private_result',{}).get('code') or result.get('private_result',{}).get('error')
  if failure_code in ('PRODUCTION_BASELINE_CHANGED','PRODUCTION_CONFIGURATION_CHANGED','LOCAL_SOURCE_CHANGED','REFERENCE_CHANGED'):
   for old in state['observations']:
    if old['tool'] in ('inspect_decoders','inspect_rules','prepare_xml','test_candidate') and old.get('args') is not None:
     old_identity=sha(canonical({'tool':old['tool'],'args':old['args']}));seen.discard(old_identity)
   state['performed']=sorted(seen);state['refs']={};state['candidate_refs']={};state['ready_candidate']=None
   state['observations'][-1]['public_result']['failure_kind']='BASELINE_CHANGED'
  if result['public_status']=='TESTS_FAILED':
   state['failures'].append('TESTS_FAILED')
   if result.get('private_result',{}).get('rollback_verified') is not True:
    status='RECOVERY_REVIEW';state['needs']='Test nie potwierdził odtworzenia sandboxa; kolejne testy tej sprawy są wstrzymane.';break
  if result['public_status']=='GUIDANCE_PUBLISHED':status='ADVISORY_READY';save(db,cid,state,status);break
  if result['public_status']=='TESTS_PASSED':
   status='READY' if ready_verified(state,base) else 'EVIDENCE_NEEDED'
   if status=='READY':state.pop('needs',None)
   if status!='READY':state['needs']='Wynik narzędzia nie ma pełnego, aktualnego potwierdzenia testu i odtworzenia.'
   save(db,cid,state,status);break
  if status in ('WAITING_MODEL','WAITING_RESOURCES'):break
  if action['tool']=='finish':
   outcome=action['args']['outcome']
   if outcome=='READY':
    status='READY' if ready_verified(state,base) else 'EVIDENCE_NEEDED'
    if status=='READY':state.pop('needs',None)
    if status!='READY':state['needs']='Model zakończył analizę bez potwierdzonego testu kandydata; wykonanie nie jest dostępne.'
   elif outcome=='NO_CHANGE_NEEDED':
    # An advisory conclusion never closes the owning task or proves recovery.
    status='OBSERVATION_ONLY';state['needs']=action['args']['reason']
   else:status='EVIDENCE_NEEDED';state['needs']=action['args']['reason']
   break
  save(db,cid,state,status,time.time()+30)
 cooldown=0 if status=='READY' else 3600 if status in TERMINAL else 900 if status=='WAITING_MODEL' else 3600 if status=='WAITING_RESOURCES' and state['observations'][-1].get('private_result',{}).get('code')=='LAB_DAILY_BUDGET' else 60
 save(db,cid,state,status,time.time()+cooldown)
 with db:db.execute('UPDATE cases SET attempts=attempts+1 WHERE id=?',(cid,))
 return {'case_id':cid,'task_id':state['task_id'],'status':status,'calls':calls,'steps':len(state['observations']),'candidate_id':state.get('ready_candidate'),'needs':state.get('needs')}


def snapshot(db,base=BASE):
 rows=[]
 for r in db.execute("SELECT * FROM cases WHERE status!='SUPERSEDED' ORDER BY priority,updated DESC LIMIT 40"):
  state=json.loads(r['state']);rows.append({'case_id':r['id'],'task_id':r['task_id'],'domain':r['domain'],'priority':r['priority'],'status':r['status'],'updated':r['updated'],'steps':len(state['observations']),'next_run':r['next_run'],'candidate_id':state.get('ready_candidate'),'needs':state.get('needs'),'last_tool':state['observations'][-1]['tool'] if state['observations'] else None,'last_result':state['observations'][-1]['public_status'] if state['observations'] else None,'sources':[{k:s[k] for k in ('id','url','sha256')} for s in state['sources']]})
 result={'version':'3.0','time':now(),'cases':rows,'counts':dict(collections.Counter(r['status'] for r in rows)),'scope':'Adaptive public-data planning, local proofs, typed XML compiler, independent strategy review and real sandbox tests. No automatic production consent.'}
 atomic(base/'reports/adaptive-agent-latest.json',result);return result


def run_unlocked(base=BASE,planner=None,tools=None,max_steps=3,max_calls=4,task_id=None):
 cfg=settings(base)
 if not cfg['enabled']:return {'status':'DISABLED'}
 max_steps=min(max_steps,cfg['steps'])
 with locked(base/'database/adaptive-agent.lock'):
  db=connect(base)
  try:
   ingest(db,collect_tasks(base));current=time.time()
   renew_advisories(db,base,current)
   # Interrupted sandbox operation must be recovered before a planner can reuse the case.
   for r in db.execute("SELECT id,state FROM cases WHERE status='RUNNING_TOOL' AND next_run<=?",(current,)).fetchall():
    state=json.loads(r['state']);state['needs']='Przerwana operacja wymaga kontroli odtworzenia i ponownego testu.';save(db,r['id'],state,'RECOVERY_REVIEW',current+3600)
   for old in db.execute("SELECT id,state FROM cases WHERE status='READY'").fetchall():
    state=json.loads(old['state'])
    verified=ready_verified(state,base)
    if verified and state.get('needs'):
     state.pop('needs',None);save(db,old['id'],state,'READY',0)
    if not verified:
     state['ready_candidate']=None;state['refs']={};state['candidate_refs']={};state['performed']=[]
     state['observations']=state['observations'][-2:];state['needs']='Stan lub ważność testu zmieniły się; agent ponownie zbiera dowody i przygotowuje kandydata.'
     save(db,old['id'],state,'REBASE_REQUIRED',current)
   hourly=db.execute('SELECT COUNT(*) FROM calls WHERE time>?',(current-3600,)).fetchone()[0]
   query="SELECT * FROM cases WHERE status NOT IN ('SUPERSEDED','READY','ADVISORY_READY','RUNNING_TOOL','RECOVERY_REVIEW','NOT_OBSERVED') AND next_run<=?";args=[current]
   if task_id:query+=' AND task_id=?';args.append(task_id)
   query+=" ORDER BY CASE WHEN status='WAITING_RESOURCES' THEN 0 WHEN attempts=0 THEN 1 ELSE 2 END,priority,updated LIMIT 50"
   row=None
   for item in db.execute(query,args).fetchall():
    state=json.loads(item['state'])
    if current-state.get('last_observed',0)>4*3600:
     state['needs']='Sprawa nie jest obecna w świeżych odczytach; nie uznano jej automatycznie za rozwiązaną.';save(db,item['id'],state,'NOT_OBSERVED',current+3600);continue
    row=item;break
   if not row:summary=snapshot(db,base);return {'status':'IDLE','cases':len(summary['cases'])}
   if hourly>=cfg['hourly_calls'] and not (row['status']=='WAITING_RESOURCES' and deferred_test(json.loads(row['state']))):
    summary=snapshot(db,base);return {'status':'HOURLY_BUDGET_PAUSED','calls_last_hour':hourly,'cases':len(summary['cases'])}
   planner=planner or PublicPlanner(base);tools=tools or Tools(base,planner=planner)
   result=advance(db,row,planner,tools,base,max_steps,max(0,min(max_calls,cfg['hourly_calls']-hourly)));snapshot(db,base)
   # Retain evidence history; prune only old terminal episodes and their events.
   with db:
    db.execute("DELETE FROM events WHERE case_id IN (SELECT id FROM cases WHERE status IN ('SUPERSEDED','OBSERVATION_ONLY') AND updated<?)",(current-30*86400,))
    db.execute("DELETE FROM cases WHERE status IN ('SUPERSEDED','OBSERVATION_ONLY') AND updated<?",(current-30*86400,));db.execute('DELETE FROM calls WHERE time<?',(current-7*86400,))
   return result
  finally:db.close()


def run(base=BASE,planner=None,tools=None,max_steps=3,max_calls=4,task_id=None):
 return run_unlocked(base,planner,tools,max_steps,max_calls,task_id)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--base',type=Path,default=BASE);p.add_argument('--task');p.add_argument('--steps',type=int,choices=range(1,9),default=3);a=p.parse_args();print(json.dumps(run(a.base,max_steps=a.steps,task_id=a.task),ensure_ascii=False))
