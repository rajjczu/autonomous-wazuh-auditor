"""Local compiler for model-selected XML operations. No model code or shell input."""
import collections,copy,difflib,json,re
from pathlib import Path
from auditor_common import BASE,atomic,canonical,configuration_fingerprint,manifest_hash,now,read_json,safe_dir,sha,relative_xml
from wazuh_xml import decoder_blocks,canonical_node,loaded_paths,parse_text


def file_references(root=Path('/var/ossec')):
 refs={};decoder_files=[];rule_files=[]
 for kind,prefix,dest in [('decoder','D',decoder_files),('rule','R',rule_files)]:
  paths=loaded_paths(root,kind)
  for path in paths:
   rel=path.relative_to(root).as_posix()
   if not rel.startswith('etc/'+('decoders/' if kind=='decoder' else 'rules/')):continue
   relative_xml(rel)
   if path.is_symlink() or not path.is_file() or path.stat().st_size>2*1024*1024:continue
   raw=path.read_bytes();ref=prefix+str(len(dest)+1);refs[ref]={'path':rel,'sha256':sha(raw),'kind':kind};dest.append(ref)
 return refs


def revoked_mapping(base=BASE):
 path=base/'data/references/enterprise-attack.json'
 if not path.exists():return {},None
 obj=read_json(path,64*1024*1024);items={r['id']:r for r in obj.get('objects',[]) if isinstance(r,dict) and r.get('id')}
 def external(row):return next((r.get('external_id') for r in row.get('external_references',[]) if r.get('source_name')=='mitre-attack'),None)
 mapping={}
 for rel in items.values():
  if rel.get('type')!='relationship' or rel.get('relationship_type')!='revoked-by':continue
  old=items.get(rel.get('source_ref'),{});new=items.get(rel.get('target_ref'),{})
  a,b=external(old),external(new)
  if old.get('revoked') and not new.get('revoked') and not new.get('x_mitre_deprecated') and re.fullmatch(r'T\d{4}(?:\.\d{3})?',str(a)) and re.fullmatch(r'T\d{4}(?:\.\d{3})?',str(b)):mapping[a]=b
 return mapping,sha(path.read_bytes())


def inspect_decoders(refs,root=Path('/var/ossec'),base=BASE):
 blocks={ref:decoder_blocks((root/row['path']).read_text()) for ref,row in refs.items() if row['kind']=='decoder'}
 operations=[];dups=0
 for index,left in enumerate(blocks):
  for right in list(blocks)[index+1:]:
   source,reference=left,right;source_blocks,reference_blocks=blocks[left],blocks[right]
   if len(source_blocks)<len(reference_blocks) or (len(source_blocks)==len(reference_blocks) and refs[reference]['path'].endswith('/local_decoder.xml')):
    source,reference=reference,source;source_blocks,reference_blocks=reference_blocks,source_blocks
   known={canonical_node(n) for _,_,n,_ in reference_blocks}
   count=sum(canonical_node(n) in known for _,_,n,_ in source_blocks)
   if count:operations.append({'operation':'deduplicate_decoders','source_ref':source,'reference_ref':reference});dups+=count
 # Only case-normalization backed by source records is eligible, never invented fields.
 try:
  from raw_evidence_collector import load_cases
  sample=read_json(base/'reports/raw-evidence-latest.json');cases,_=load_cases(base,sample['sample_id'])
  canonical_fields={k for c in cases for k in (c['metadata'].get('eventdata') or {})}
 except (OSError,ValueError,KeyError):canonical_fields=set()
 public_fields={'DestinationIp','destinationIp','DestinationPort','destinationPort','SourceIp','sourceIp','SourcePort','sourcePort','image','Image','user','User','processGuid','ProcessGuid'}
 for ref,values in blocks.items():
  fields={f.strip() for _,_,n,_ in values for order in n.findall('order') for f in (order.text or '').split(',')}
  for old in sorted(fields):
   target=next((k for k in sorted(canonical_fields&public_fields) if old.casefold()==k.casefold() and old!=k),None)
   if target:operations.append({'operation':'normalize_decoder_field','source_ref':ref,'from_field':old,'to_field':target})
 return {'status':'DECODERS_INSPECTED','duplicate_definitions':dups,'operations':operations[:16]}


def inspect_rules(refs,root=Path('/var/ossec'),base=BASE):
 mapping,digest=revoked_mapping(base);operations=[];counts={'rules':0,'zero_level':0,'revoked_references':0}
 for ref,row in refs.items():
  if row['kind']!='rule':continue
  tree=parse_text((root/row['path']).read_text());nodes=list(tree.iter('rule'));counts['rules']+=len(nodes)
  counts['zero_level']+=sum(n.get('level')=='0' for n in nodes)
  old=[n.text.strip() for n in tree.findall('.//rule/mitre/id') if n.text and n.text.strip() in mapping]
  if old:operations.append({'operation':'replace_revoked_mitre','source_ref':ref});counts['revoked_references']+=len(old)
 return {'status':'RULES_INSPECTED','counts':counts,'operations':operations,'reference_sha256':digest,'warning':'No suppression without independently confirmed FP scope and positive/negative evidence.'}


def deduplicate(source,reference):
 known={canonical_node(n) for _,_,n,_ in decoder_blocks(reference)};chunks=[];end=0;removed=[]
 old=decoder_blocks(source)
 for start,stop,node,raw in old:
  if canonical_node(node) in known:
   chunks.append(source[end:start]);end=stop;removed.append(node.get('name'))
 chunks.append(source[end:]);out=''.join(chunks)
 if not removed:raise ValueError('NO_IDENTICAL_DECODERS')
 expected=[canonical_node(n) for _,_,n,_ in old if canonical_node(n) not in known]
 if [canonical_node(n) for _,_,n,_ in decoder_blocks(out)]!=expected:raise ValueError('NON_REDUNDANT_CHANGE')
 return out,{'definitions_removed':len(removed),'decoder_names':sorted(set(removed))}


def normalize_order(text,old,new,cases):
 if not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.]{0,100}',old) or old==new or old.casefold()!=new.casefold():raise ValueError('FIELD_RENAME_NOT_CASE_EQUIVALENT')
 if not any(new in (c['metadata'].get('eventdata') or {}) for c in cases):raise ValueError('FIELD_NAME_NOT_IN_SOURCE_RECORDS')
 changes=0
 def order(match):
  nonlocal changes
  fields=[f.strip() for f in match[2].split(',')]
  if old not in fields:return match[0]
  if new in fields:raise ValueError('FIELD_RENAME_COLLISION')
  changes+=fields.count(old);fields=[new if f==old else f for f in fields]
  return match[1]+', '.join(fields)+match[3]
 out=re.sub(r'(<order\b[^>]*>)(.*?)(</order\s*>)',order,text,flags=re.S)
 if not changes:raise ValueError('FIELD_NOT_CONFIGURED')
 parse_text(out);return out,{'renames':[{'from':old,'to':new}],'fields_changed':changes}


def replace_mitre(text,mapping):
 changes={}
 def block(match):
  def identifier(m):
   old=m[2].strip();new=mapping.get(old)
   if not new:return m[0]
   changes[old]=new;return m[1]+new+m[3]
  return re.sub(r'(<id>)([^<]+)(</id>)',identifier,match[0])
 out=re.sub(r'<mitre\b[^>]*>.*?</mitre\s*>',block,text,flags=re.S)
 if not changes:raise ValueError('NO_REVOKED_MITRE_REFERENCE')
 parse_text(out);return out,{'mitre_replacements':changes}


def expected_after(before,contract):
 """Independent oracle: preserve all output except exactly the declared local repair."""
 expected=copy.deepcopy(before);comparison=contract['comparison'];affected=0
 if comparison=='EXACT_EQUIVALENCE':return expected,len(before)
 if comparison=='DECODER_FIELD_RENAME':
  for case in expected:
   for item in contract['renames']:
    old,new=item['from'],item['to'];decoder=case['decoder']
    # Wazuh displays dynamic Sysmon fields with eventdata. prefix.
    candidates=[old,'eventdata.'+old]
    for source in candidates:
     if source not in decoder:continue
     target=source[:-len(old)]+new
     if target in decoder:raise ValueError('DECODER_OUTPUT_COLLISION')
     decoder[target]=decoder.pop(source);affected+=1
 elif comparison=='MITRE_REPLACEMENT':
  for case in expected:
   for key,value in list(case['rule'].items()):
    if 'mitre' not in key.lower():continue
    for old,new in contract['mitre_replacements'].items():
     value,count=re.subn(r'(?<![\w.])'+re.escape(old)+r'(?![\w.])',new,value);affected+=count
    case['rule'][key]=value
 else:raise ValueError('UNKNOWN_ADAPTIVE_TEST_CONTRACT')
 if not affected:raise ValueError('NO_RELEVANT_TEST_COVERAGE')
 return expected,affected


def verify_source_fields(before,cases,contract):
 if contract['comparison']!='DECODER_FIELD_RENAME':return
 relevant=0
 for observed,case in zip(before,cases):
  data=case['metadata'].get('eventdata') or {}
  for item in contract['renames']:
   for name in (item['from'],'eventdata.'+item['from']):
    if name not in observed['decoder']:continue
    if item['to'] not in data or str(data[item['to']])!=observed['decoder'][name]:raise ValueError('FIELD_VALUE_NOT_PROVEN_BY_SOURCE')
    relevant+=1
 if not relevant:raise ValueError('NO_RELEVANT_TEST_COVERAGE')


def compare(before,after,contract):
 expected,affected=expected_after(before,contract)
 if not before or len(before)!=len(after) or after!=expected:raise RuntimeError('ADAPTIVE_RESULT_ORACLE_MISMATCH')
 return [{'case':i,'sections':[k for k in a if a[k]!=b.get(k)]} for i,(a,b) in enumerate(zip(before,after)) if a!=b]


def compile_candidate(action,refs,sources,review,task_id,base=BASE,root=Path('/var/ossec'),production=None,cases_loader=None):
 if review.get('verdict')!='AGREE' or not review.get('model') or not action.get('model') or action['model']==review['model'] or not sources:raise ValueError('PUBLIC_STRATEGY_NOT_REVIEWED')
 if not action.get('citations') or not set(action['citations'])<={s['id'] for s in sources}:raise ValueError('PLAN_SOURCE_CITATIONS')
 args=action['args'];operation=args['operation'];source=refs.get(args['source_ref'])
 if not source:raise ValueError('UNKNOWN_LOCAL_REFERENCE')
 rel=relative_xml(source['path']);path=root/rel
 if path.is_symlink() or not path.is_file() or sha(path.read_bytes())!=source['sha256']:raise ValueError('LOCAL_SOURCE_CHANGED')
 from raw_evidence_collector import load_cases
 sample=read_json(base/'reports/raw-evidence-latest.json');cases,evidence_sha=(cases_loader or load_cases)(base,sample['sample_id'])
 original=path.read_bytes();text=original.decode();contract={'comparison':'EXACT_EQUIVALENCE','required_event_ids':['1','3','5'],'minimum_cases':3,'unexpected_warnings':0,'rollback_required':True}
 details={};dependencies=[]
 if operation=='deduplicate_decoders':
  reference=refs.get(args.get('reference_ref'))
  if source['kind']!='decoder' or not reference or reference['kind']!='decoder' or reference['path']==rel:raise ValueError('DECODER_REFERENCE_REQUIRED')
  other=root/reference['path']
  if other.is_symlink() or sha(other.read_bytes())!=reference['sha256']:raise ValueError('REFERENCE_CHANGED')
  output,details=deduplicate(text,other.read_text());dependencies.append(reference)
  reason='Usunięcie '+str(details['definitions_removed'])+' identycznych definicji dekoderów wybranych po analizie źródeł i lokalnym porównaniu; druga kopia pozostaje.'
 elif operation=='normalize_decoder_field':
  if source['kind']!='decoder':raise ValueError('DECODER_SOURCE_REQUIRED')
  output,details=normalize_order(text,args.get('from_field',''),args.get('to_field',''),cases);contract.update(comparison='DECODER_FIELD_RENAME',renames=details['renames'])
  reason='Ujednolicenie wielkości liter nazwy pola dekodera z rzeczywistym polem w źródłowych zdarzeniach. Wszystkie pozostałe pola i detekcje muszą pozostać identyczne.'
 elif operation=='replace_revoked_mitre':
  if source['kind']!='rule':raise ValueError('RULE_SOURCE_REQUIRED')
  mapping,reference_sha=revoked_mapping(base);output,details=replace_mitre(text,mapping);contract.update(comparison='MITRE_REPLACEMENT',mitre_replacements=details['mitre_replacements']);details['reference_sha256']=reference_sha
  reason='Zastąpienie wycofanych identyfikatorów MITRE ich następcami wskazanymi przez oficjalne relacje revoked-by. Pozostałe wyniki detekcji muszą pozostać identyczne.'
 else:raise ValueError('UNSUPPORTED_TYPED_OPERATION')
 if original==output.encode():raise ValueError('NO_EFFECT')
 if production is None:
  import lab_integrity
  production=lab_integrity.manifest()
 if production['errors']:raise ValueError('PRODUCTION_MANIFEST_ERRORS')
 evidence={'sample_id':sample['sample_id'],'manifest_sha256':evidence_sha,'case_count':len(cases),'historical':True,'representative':False}
 public_sources=[{k:s[k] for k in ('id','url','sha256')} for s in sources]
 identity={'operation':operation,'path':rel,'base':sha(original),'new':sha(output.encode()),'production':sha(canonical(production)),'configuration':configuration_fingerprint(root),'evidence':evidence,'contract':contract,'compiler_sha256':sha(Path(__file__).read_bytes())}
 kind=source['kind'];cid=kind+'-'+sha(canonical(identity))[:24];folder=safe_dir(base/'proposals/candidates'/cid)
 manifest={'schema':1,'id':cid,'type':kind,'template':'adaptive-'+operation,'reason':reason,'task_id':task_id,
  'problem':{'deduplicate_decoders':'Te same definicje dekoderów są skonfigurowane więcej niż raz.','normalize_decoder_field':'Nazwa pola dekodera różni się wielkością liter od pola w źródłowym zdarzeniu.','replace_revoked_mitre':'Reguły wskazują identyfikatory technik wycofane w oficjalnej macierzy ATT&CK.'}[operation],
  'expected_benefit':{'deduplicate_decoders':'Prostsze utrzymanie definicji; nie wykazano redukcji alertów ani obciążenia.','normalize_decoder_field':'Spójna nazwa pola zgodna z oryginalnym zdarzeniem, przy zachowaniu pozostałych detekcji.','replace_revoked_mitre':'Aktualne mapowanie na oficjalnego następcę techniki, przy zachowaniu pozostałych wyników.'}[operation],
  'changes':[{'path':rel,'base_sha256':sha(original),'new_sha256':sha(output.encode()),'artifact':'payload.xml'}],
  'production_fingerprint':identity['production'],'evidence':evidence,'dependency_analysis':{'operation':operation,**details,'read_only_dependencies':dependencies},
  'test_plan':['pełna regresja bazowa','źródłowe zdarzenia przed/po','niezależna wyrocznia wyników dla zadeklarowanej operacji','warianty ujemne','pełna regresja kandydata','obowiązkowy rollback SHA-256','regresja po odtworzeniu'],
  'expected_results':contract,'research':{'sources':public_sources,'public_strategy_review':review,'primary_model':action.get('model')},
  'risk':'Zmiana prywatnego rulesetu. Historyczne próbki mają ograniczone pokrycie i nie dowodzą aktualnego FP. Model ocenił wyłącznie publiczną strategię, a nie prywatne XML. Wdrożenie wymaga jednej jawnej zgody operatora.',
  'rollback':'Odtworzenie dokładnych kopii plików i restart managera, gdy wymagany. Sandbox: trwały dziennik, dzierżawa i niezależne odzyskiwanie.',
  'approval_status':'PENDING_HUMAN_REVIEW','automatic_production_deployment':False}
 if (folder/'manifest.json').exists():
  # Public review timestamps or wording do not change an existing immutable artifact.
  old=read_json(folder/'manifest.json')
  if old['changes']!=manifest['changes'] or old['production_fingerprint']!=manifest['production_fingerprint'] or old['expected_results']!=contract:raise ValueError('IMMUTABLE_CANDIDATE_CONFLICT')
  return {'id':cid,'manifest_sha256':manifest_hash(old),'status':read_json(folder/'state.json')['status']}
 atomic(folder/'payload.xml',output.encode(),raw=True)
 atomic(folder/'change.diff',''.join(difflib.unified_diff(text.splitlines(True),output.splitlines(True),fromfile='baseline/'+path.name,tofile='candidate/'+path.name)).encode(),raw=True)
 atomic(folder/'manifest.json',manifest)
 state={'id':cid,'manifest_sha256':manifest_hash(manifest),'status':'CANDIDATE_NOT_TESTED','time':now(),'deployment_allowed':False};atomic(folder/'state.json',state)
 return state
