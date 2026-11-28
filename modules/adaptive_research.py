"""Bounded discovery in verified public sources, selected by the planner."""
import hashlib,json,re,sqlite3,time,urllib.request,urllib.error
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit,urlencode
from auditor_common import BASE,atomic,canonical,read_json,sha

DOCS={
 'wazuh_rules':'https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html',
 'wazuh_decoders':'https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html',
 'wazuh_logtest':'https://documentation.wazuh.com/current/user-manual/ruleset/testing.html',
 'wazuh_agents':'https://documentation.wazuh.com/current/user-manual/agent/agent-management/agent-connection.html',
 'wazuh_performance':'https://documentation.wazuh.com/current/user-manual/manager/wazuh-server-cluster/cluster-nodes-configuration.html',
 'wazuh_vulnerability':'https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html',
 'wazuh_syscollector':'https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/configuration.html',
 'wazuh_limits':'https://documentation.wazuh.com/current/user-manual/reference/internal-options.html'}
VOCAB=set('wazuh rules rule decoder decoders logtest json field fields order regex pcre2 duplicate duplicates identical conflict mapping mitre attack technique revoked deprecated reference references database socket startup service restart agent agents disconnected never connected telemetry powershell defender channel sysmon process event queue backlog virustotal hash cache api quota rate cpu memory disk io iowait resource performance vulnerability cve package patch system inventory syscollector linux windows permissions file descriptors limit systemd timeout correlation suppression false positive negative test regression rollback'.split())
VOCAB.update('error warning wdb nofile failure failed invalid schema context configuration analysisd logcollector ossec init ssl tls filebeat indexer dashboard'.split())
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
class Text(HTMLParser):
 def __init__(self):super().__init__();self.skip=0;self.parts=[]
 def handle_starttag(self,tag,attrs):
  if tag in ('script','style','nav'):self.skip+=1
 def handle_endtag(self,tag):
  if tag in ('script','style','nav'):self.skip=max(0,self.skip-1)
 def handle_data(self,data):
  value=' '.join(data.split())
  if not self.skip and len(value)>=25:self.parts.append(value)

def public_query(query):
 if not isinstance(query,str) or len(query)>160:raise ValueError('PUBLIC_QUERY_SIZE')
 # Remove complete addresses first: a public word inside a private URL is still private context.
 query=re.sub(r'https?://\S+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\b',' ',query,flags=re.I)
 words=re.findall(r'[a-z][a-z0-9_-]*',query.lower())
 tokens=[w for w in words if w in VOCAB]
 if not tokens:raise ValueError('PUBLIC_QUERY_NO_APPROVED_TERMS')
 cves=re.findall(r'CVE-\d{4}-\d{4,}',query,re.I)
 return list(dict.fromkeys([c.upper() for c in cves]+tokens))[:10]

def rank_docs(tokens):
 labels={'wazuh_rules':{'rule','rules','correlation','suppression','mitre','mapping'},'wazuh_decoders':{'decoder','decoders','duplicate','duplicates','field','order','regex','json'},'wazuh_logtest':{'logtest','test','regression','rollback'},'wazuh_agents':{'agent','agents','disconnected','connected'},'wazuh_performance':{'disk','cpu','memory','queue','performance'},'wazuh_vulnerability':{'vulnerability','cve','package','patch'},'wazuh_syscollector':{'inventory','syscollector','telemetry'},'wazuh_limits':{'limit','startup','descriptors','socket','timeout','systemd'}}
 return sorted(DOCS,key=lambda k:len(set(tokens)&labels[k]),reverse=True)[:3]

def fetch(name,base=BASE,opener=None):
 is_cve=bool(re.fullmatch(r'CVE-\d{4}-\d{4,8}',name))
 if name not in DOCS and not is_cve:raise ValueError('PUBLIC_SOURCE_DENIED')
 if is_cve:
  _,year,number=name.split('-');url='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'+year+'/'+str(int(number)//1000)+'xxx/'+name+'.json'
 else:url=DOCS[name]
 path=base/'data/upstream/adaptive-docs'/(name+'.json')
 if path.exists():
  old=read_json(path,1024*1024)
  if old.get('url')==url and 0<=time.time()-path.stat().st_mtime<=86400 and old.get('sha256') and old.get('text'):return old
 opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 req=urllib.request.Request(url,headers={'User-Agent':'Wazuh-Auditor/3.0'})
 with opener.open(req,timeout=12) as response:raw=response.read(3*1024*1024+1)
 if len(raw)>3*1024*1024:raise ValueError('PUBLIC_DOCUMENT_TOO_LARGE')
 if is_cve:
  import json
  record=json.loads(raw);cna=record.get('containers',{}).get('cna',{})
  if record.get('cveMetadata',{}).get('cveId')!=name:raise ValueError('CVE_RECORD_MISMATCH')
  text=json.dumps({'id':name,'state':record.get('cveMetadata',{}).get('state'),'descriptions':cna.get('descriptions',[]),'affected':cna.get('affected',[]),'solutions':cna.get('solutions',[]),'workarounds':cna.get('workarounds',[]),'references':cna.get('references',[])},ensure_ascii=False)[:12000]
 else:
  parser=Text();parser.feed(raw.decode('utf-8',errors='replace'))
  text='\n'.join(dict.fromkeys(parser.parts))
  lines=[line for line in text.splitlines() if any(word in line.lower() for word in ('rule','decoder','field','order','test','queue','agent','memory','mitre','limit','reference','package','vulnerab'))]
  text='\n'.join(lines)[:9000]
 if len(text)<100:raise ValueError('PUBLIC_DOCUMENT_EMPTY')
 obj={'id':('cve_'+name if is_cve else name),'url':url,'sha256':sha(raw),'text':text}
 if is_cve:obj.update(cve_id=name,cve_state=record.get('cveMetadata',{}).get('state'))
 atomic(path,obj);return obj

def github_issues(tokens,base=BASE,opener=None):
 import json
 query='repo:wazuh/wazuh '+' '.join(tokens)
 cache=base/'data/upstream/adaptive-docs'/('issues-'+sha(query.encode())[:24]+'.json')
 if cache.exists() and 0<=time.time()-cache.stat().st_mtime<=21600:return read_json(cache,131072)['sources']
 opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 url='https://api.github.com/search/issues?'+urlencode({'q':query,'per_page':3,'sort':'updated'})
 req=urllib.request.Request(url,headers={'User-Agent':'Wazuh-Auditor/3.0','Accept':'application/vnd.github+json'})
 with opener.open(req,timeout=12) as response:raw=response.read(2*1024*1024+1)
 if len(raw)>2*1024*1024:raise ValueError('PUBLIC_SEARCH_TOO_LARGE')
 data=json.loads(raw)
 if data.get('incomplete_results'):raise ValueError('PUBLIC_SEARCH_INCOMPLETE')
 sources=[]
 for item in data.get('items',[])[:3]:
  if not re.fullmatch(r'https://github.com/wazuh/wazuh/(?:issues|pull)/[0-9]+',str(item.get('html_url',''))):continue
  text=(str(item.get('title',''))+'\n'+str(item.get('body','')))[:4500]
  sources.append({'id':'wazuh_issue_'+str(item['number']),'url':item['html_url'],'sha256':sha(text.encode()),'text':text,'scope':'Public issue report, a hypothesis requiring local verification, not a verified fix.'})
 atomic(cache,{'sources':sources});return sources


def search(query,base=BASE,fetcher=fetch,issue_fetcher=github_issues):
 tokens=public_query(query);sources=[];failures=[]
 names=[t for t in tokens if t.startswith('CVE-')]+rank_docs(tokens)
 for name in names[:4]:
  try:sources.append(fetcher(name,base))
  except Exception as error:failures.append({'source':name,'code':type(error).__name__})
 if issue_fetcher is not None:
  try:sources.extend(issue_fetcher(tokens,base))
  except Exception as error:failures.append({'source':'official_repository_search','code':type(error).__name__})
 knowledge=base/'database/knowledge.db'
 if knowledge.exists():
  expression=' OR '.join('"'+w+'"' for w in tokens if w not in ('wazuh','test') and not w.startswith('CVE-'))
  if expression:
   try:
    with sqlite3.connect(knowledge.resolve().as_uri()+'?mode=ro',uri=True,timeout=5) as db:
     rows=db.execute('SELECT repo,path,commit_id,sha256,content FROM docs WHERE docs MATCH ? ORDER BY rank LIMIT 4',(expression,)).fetchall()
    for repo,path,commit,digest,content in rows:
     repository={'socfortress':'socfortress/Wazuh-Rules','sigma':'SigmaHQ/sigma'}.get(repo)
     if not repository or not re.fullmatch('[0-9a-f]{40}',commit) or path.startswith('/') or '..' in Path(path).parts:continue
     sources.append({'id':'repo_'+digest[:24],'url':'https://github.com/'+repository+'/blob/'+commit+'/'+path,'sha256':digest,'text':content[:4500]})
   except sqlite3.Error:failures.append({'source':'local_public_index','code':'INDEX_UNAVAILABLE'})
 return {'query':' '.join(tokens),'sources':sources[:6],'failures':failures,'scope':'Only fixed official URLs and previously verified public repositories; no private query terms sent over network.'}
