"""Daily validated ATT&CK Enterprise/Mobile/ICS and CISA KEV reference refresh.
Only auditor-owned data is replaced. Wazuh's native database is never edited.
"""
import datetime as dt,json,re,urllib.request
from pathlib import Path
from auditor_common import BASE,atomic,now,read_json,sha,locked

ROOT='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/'
KEV='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

def download(url,maximum):
    if url!=ROOT+'index.json' and url!=KEV and not re.fullmatch(re.escape(ROOT)+r'(enterprise|mobile|ics)-attack/\1-attack-[0-9]+\.[0-9]+\.json',url):raise ValueError('REFERENCE_URL_DENIED')
    from alert_intelligence import NoRedirect
    req=urllib.request.Request(url,headers={'User-Agent':'Wazuh-Auditor/2.6','Accept':'application/json'})
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=90) as response:raw=response.read(maximum+1)
    if len(raw)>maximum:raise ValueError('REFERENCE_TOO_LARGE')
    return raw

def version(value):
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',value):raise ValueError('REFERENCE_VERSION')
    return tuple(map(int,value.split('.')))

def latest(index,domain):
    prefix=ROOT+domain+'-attack/'+domain+'-attack-'
    values=[v for c in index.get('collections',[]) for v in c.get('versions',[]) if v.get('url','').startswith(prefix) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',v.get('version',''))]
    if not values:raise ValueError('REFERENCE_COLLECTION_MISSING')
    item=max(values,key=lambda v:version(v['version']))
    if item['url']!=prefix+item['version']+'.json':raise ValueError('REFERENCE_COLLECTION_URL')
    return item

def validate(raw,domain,expected_version):
    data=json.loads(raw);objects=data.get('objects',[])
    if data.get('type')!='bundle' or not isinstance(objects,list):raise ValueError('REFERENCE_NOT_STIX')
    collections=[o for o in objects if o.get('type')=='x-mitre-collection']
    if not any(o.get('x_mitre_version')==expected_version for o in collections):raise ValueError('REFERENCE_VERSION_MISMATCH')
    count=sum(o.get('type')=='attack-pattern' for o in objects)
    if count<({'enterprise':500,'mobile':50,'ics':50}[domain]):raise ValueError('REFERENCE_TRUNCATED')
    return count

def run(base=BASE):
    folder=base/'data/references';folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    with locked(base/'database/reference-updates.lock'):
        report={'time':now(),'status':'OK','sources':{},'scope':'Dane audytora; bez zmian mitre.db, reguł i konfiguracji Wazuh. Sigma/SOCFortress: istniejąca osobna synchronizacja dobowa.'}
        try:
            from wazuh_xml import fragment
            settings=[{'enabled':n.findtext('enabled'),'index_status':n.findtext('index-status'),'feed_update_interval':n.findtext('feed-update-interval')} for n in fragment(Path('/var/ossec/etc/ossec.conf')).iter('vulnerability-detection')]
            report['wazuh_native_feed']={'settings':settings,'freshness':'NOT_INDEPENDENTLY_VERIFIED','note':'Wazuh aktualizuje własny feed CTI. Audytor odczytuje i porównuje aktualny inwentarz; nie wymusza zmiany konfiguracji ani aktualizacji pakietów hosta.'}
        except (OSError,ValueError):report['wazuh_native_feed']={'status':'UNAVAILABLE'}
        try:index=json.loads(download(ROOT+'index.json',2*1024*1024))
        except Exception as e:index=None;report.update(status='PARTIAL',index_error=type(e).__name__)
        for domain in ('enterprise','mobile','ics'):
            try:
                if index is None:raise ValueError('INDEX_UNAVAILABLE')
                item=latest(index,domain);meta_path=folder/(domain+'-metadata.json')
                old=read_json(meta_path) if meta_path.exists() else {}
                target=folder/(domain+'-attack.json')
                if old and version(item['version'])<version(old['version']):raise ValueError('REFERENCE_DOWNGRADE')
                if old.get('version')==item['version'] and old.get('modified')==item.get('modified') and target.exists() and sha(target.read_bytes())==old.get('sha256'):
                    report['sources'][domain]={**old,'status':'UNCHANGED','checked_at':now()};continue
                raw=download(item['url'],128*1024*1024);count=validate(raw,domain,item['version'])
                if target.exists():atomic(folder/(domain+'-previous.json'),target.read_bytes(),raw=True)
                atomic(target,raw,raw=True)
                row={'version':item['version'],'modified':item['modified'],'sha256':sha(raw),'techniques':count,'checked_at':now(),'status':'UPDATED','url':item['url']}
                atomic(meta_path,row);report['sources'][domain]=row
                if domain=='enterprise':
                    # Same validated catalog consumed by the existing audit; original module is not run here.
                    dest=base/'data/mitre';dest.mkdir(parents=True,exist_ok=True,mode=0o700)
                    atomic(dest/'enterprise-attack.json',raw,raw=True)
                    atomic(dest/'download.json',{'sha256':sha(raw),'checked_at':now(),'count':count,'source':item['url']})
            except Exception as e:report['sources'][domain]={'status':'FAILED_LAST_GOOD_RETAINED','error_type':type(e).__name__};report['status']='PARTIAL'
        try:
            raw=download(KEV,12*1024*1024);data=json.loads(raw);rows=data.get('vulnerabilities')
            if not isinstance(rows,list) or len(rows)!=int(data.get('count',-1)) or len(rows)<500 or any(not re.fullmatch(r'CVE-\d{4}-\d{4,}',r.get('cveID','')) for r in rows):raise ValueError('KEV_VALIDATION')
            atomic(folder/'cisa-kev.json',raw,raw=True)
            report['sources']['kev']={'status':'OK','count':len(rows),'release':data.get('catalogVersion'),'checked_at':now()}
        except Exception as e:report['sources']['kev']={'status':'FAILED_LAST_GOOD_RETAINED','error_type':type(e).__name__};report['status']='PARTIAL'
        atomic(base/'reports/reference-updates-latest.json',report)
        return report

if __name__=='__main__':print(json.dumps(run()))
