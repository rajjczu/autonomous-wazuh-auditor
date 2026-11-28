"""Low overhead Linux measurements. Never reads command lines or process environments."""
import glob,json,os,re,shutil,sqlite3,time
from pathlib import Path
from auditor_common import BASE,atomic,now
import monitor_store as store

DEFAULTS={'cpu_percent':95,'cpu_seconds':300,'iowait_percent':95,'disk_seconds':600,
          'disk_util_percent':98,'disk_await_ms':100,'disk_queue':4,
          'memory_available_percent':5,'memory_seconds':300,'disk_used_percent':95}

def cpu_snapshot():return list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))

def cpu_delta(a,b):
    d=[max(0,y-x) for x,y in zip(a,b)];total=sum(d) or 1
    return {'cpu_percent':round(100*(total-d[3]-d[4])/total,2),'iowait_percent':round(100*d[4]/total,2)}

def disk_snapshot():
    dev=os.stat('/var/ossec').st_dev;target=(os.major(dev),os.minor(dev));out={}
    for line in Path('/proc/diskstats').read_text().splitlines():
        x=line.split()
        if len(x)<14:continue
        if (int(x[0]),int(x[1]))==target:out[x[2]]=list(map(int,x[3:14]))
    return out

def disk_delta(a,b,seconds):
    rows=[]
    for dev,y in b.items():
        if dev not in a:continue
        d=[max(0,q-p) for p,q in zip(a[dev],y)];ops=d[0]+d[4]
        rows.append({'device':dev,'util_percent':round(min(100,d[9]/(seconds*10)),2),
                     'await_ms':round((d[3]+d[7])/ops,2) if ops else 0,
                     'queue_depth':round(d[10]/(seconds*1000),2),'inflight':y[8],
                     'iops':round(ops/seconds,2),'read_mib_s':round(d[2]*512/seconds/2**20,2),
                     'write_mib_s':round(d[6]*512/seconds/2**20,2)})
    return rows

def processes():
    rows={}
    for path in Path('/proc').glob('[0-9]*'):
        try:
            stat=(path/'stat').read_text();fields=stat.rsplit(')',1)[1].split()
            io={k:int(v) for k,v in (line.split(':',1) for line in (path/'io').read_text().splitlines())}
            group=(path/'cgroup').read_text();service=re.findall(r'([A-Za-z0-9@_.-]+\.service)',group)
            rows[int(path.name)]={'name':stat.split('(',1)[1].rsplit(')',1)[0][:60],
              'start':int(fields[19]),'ticks':int(fields[11])+int(fields[12]),
              'rss_mib':round(int(fields[21])*os.sysconf('SC_PAGE_SIZE')/2**20,1),
              'read':io.get('read_bytes',0),'write':io.get('write_bytes',0),'service':service[-1] if service else None}
        except (OSError,ValueError,IndexError):continue
    return rows

def process_delta(a,b,seconds):
    out=[]
    for pid,row in b.items():
        old=a.get(pid)
        if not old or old['start']!=row['start']:continue
        out.append({'pid':pid,'name':row['name'],'service':row['service'],'rss_mib':row['rss_mib'],
           'cpu_percent_one_core':round(max(0,row['ticks']-old['ticks'])/os.sysconf('SC_CLK_TCK')/seconds*100,1),
           'read_mib_s':round(max(0,row['read']-old['read'])/seconds/2**20,2),
           'write_mib_s':round(max(0,row['write']-old['write'])/seconds/2**20,2)})
    return sorted(out,key=lambda x:x['cpu_percent_one_core']+10*(x['read_mib_s']+x['write_mib_s']),reverse=True)[:8]

def queues():
    result={}
    for path in Path('/var/ossec/var/run').glob('*.state'):
        if path.stat().st_size>1024*1024:continue
        values={}
        for line in path.read_text(errors='replace').splitlines():
            line=line.replace(chr(39),'').replace(chr(34),'')
            m=re.fullmatch(r'\s*([a-z_0-9]+)\s*=\s*([0-9.]+)\s*',line)
            if m and any(x in m[1] for x in ('queue','events','eps','rate')):values[m[1]]=float(m[2])
        if values:result[path.name]=values
    return result

def sample(seconds=2):
    ca=cpu_snapshot();da=disk_snapshot();pa=processes();start=time.monotonic();time.sleep(seconds)
    cb=cpu_snapshot();db=disk_snapshot();pb=processes();elapsed=time.monotonic()-start
    m={k:int(v.split()[0]) for k,v in (x.split(':',1) for x in Path('/proc/meminfo').read_text().splitlines())}
    usage=shutil.disk_usage('/var/ossec');load=Path('/proc/loadavg').read_text().split()
    pressure={}
    for p in Path('/proc/pressure').glob('*'):
        pressure[p.name]=[{k:float(v) for k,v in re.findall(r'(avg10|avg60|avg300)=([0-9.]+)',line)} for line in p.read_text().splitlines()]
    procs={k:int(v) for k,v in re.findall(r'^(procs_running|procs_blocked) (\d+)$',Path('/proc/stat').read_text(),re.M)}
    return {'time':now(),'epoch':time.time(),'sample_seconds':round(elapsed,2),'cores':os.cpu_count(),**cpu_delta(ca,cb),
      'load_1_5_15':list(map(float,load[:3])),**procs,'memory_available_percent':round(100*m['MemAvailable']/m['MemTotal'],2),
      'memory_available_mib':round(m['MemAvailable']/1024),'memory_total_mib':round(m['MemTotal']/1024),
      'swap_used_mib':round((m['SwapTotal']-m['SwapFree'])/1024),'disk_used_percent':round(100*usage.used/usage.total,2),
      'disk_free_gib':round(usage.free/2**30,1),'disks':disk_delta(da,db,elapsed),'top_processes':process_delta(pa,pb,elapsed),
      'pressure':pressure,'queues':queues()}

def conditions(row,limits=DEFAULTS):
    return {'CPU':(row['cpu_percent']>=limits['cpu_percent'],limits['cpu_seconds']),
      'IOWAIT':(row['iowait_percent']>=limits['iowait_percent'],limits['disk_seconds']),
      'DISK_LATENCY':(any(d['util_percent']>=limits['disk_util_percent'] and (d['await_ms']>=limits['disk_await_ms'] or d['queue_depth']>=limits['disk_queue']) for d in row['disks']),limits['disk_seconds']),
      'MEMORY':(row['memory_available_percent']<limits['memory_available_percent'],limits['memory_seconds']),
      'DISK_SPACE':(row['disk_used_percent']>=limits['disk_used_percent'],300)}

def transitions(state,conditions,epoch,max_gap=180):
    events=[];previous=state.get('last',epoch);gap=epoch-previous
    for name,(bad,duration) in conditions.items():
        item=state.setdefault(name,{'since':None,'active':False,'clear':None})
        if gap<0 or gap>max_gap:item['since']=None;item['clear']=None
        if bad:
            item['clear']=None
            if item['since'] is None:item['since']=epoch
            if not item['active'] and epoch-item['since']>=duration:
                item['active']=True;events.append((name,'OPEN',item['since']))
        else:
            item['since']=None
            if item['clear'] is None:item['clear']=epoch
            if item['active'] and epoch-item['clear']>=300:item['active']=False;events.append((name,'RECOVERED',item['clear']))
    state['last']=epoch
    return events

def describe(row):
    out=[f"CPU: {row.get('cpu_percent','?')}%; iowait: {row.get('iowait_percent','?')}%; rdzenie: {row.get('cores','?')}; load: {row.get('load_1_5_15')}",
         f"RAM dostępny: {row.get('memory_available_mib','?')}/{row.get('memory_total_mib','?')} MiB ({row.get('memory_available_percent','?')}%); swap zajęty: {row.get('swap_used_mib','?')} MiB.",
         f"Dysk zajęty: {row.get('disk_used_percent','?')}%; wolne: {row.get('disk_free_gib','?')} GiB; procesy czekające na I/O: {row.get('procs_blocked','?')}."]
    for d in row.get('disks',[]):out.append(f"{d['device']}: zajętość {d['util_percent']}%, opóźnienie {d['await_ms']} ms, kolejka {d['queue_depth']}, {d['iops']} IOPS, odczyt/zapis {d['read_mib_s']}/{d['write_mib_s']} MiB/s.")
    for name,q in row.get('queues',{}).items():
        active=[f'{k}={v:g}' for k,v in q.items() if ('usage' in k or 'dropped' in k or k=='queue_size') and v]
        out.append(name+': '+(', '.join(active) if active else 'zerowe użycie kolejek; liczniki strat narastające od startu procesu'))
    for name,q in row.get('queues',{}).items():
        capacity=max([v for k,v in q.items() if k.endswith('queue_size')],default=0)
        if capacity:out.append(name+f': pojemność największej kolejki {capacity:g} zdarzeń.')
    for p in row.get('top_processes',[])[:4]:out.append(f"Proces {p['name']} PID {p['pid']}: CPU {p['cpu_percent_one_core']}% rdzenia, RAM {p['rss_mib']} MiB, I/O {p['read_mib_s']}/{p['write_mib_s']} MiB/s.")
    return '\n'.join(out)

def run(base=BASE):
    with store.connect(base) as db:
        row=sample();state=store.get(db,'pressure',{});events=transitions(state,conditions(row),row['epoch'])
        store.put(db,'pressure',state)
        with db:
            db.execute('INSERT OR REPLACE INTO samples VALUES(?,?)',(row['epoch'],json.dumps(row)))
            db.execute('DELETE FROM samples WHERE time<?',(row['epoch']-7*86400,))
        peaks=[json.loads(r[0]) for r in db.execute('SELECT value FROM samples WHERE time>?',(row['epoch']-12*3600,))]
        row['history_12h']={'samples':len(peaks),'cpu_peak':max(x['cpu_percent'] for x in peaks),'iowait_peak':max(x['iowait_percent'] for x in peaks),'coverage_seconds':round(row['epoch']-peaks[0]['epoch']) if peaks else 0,'note':'Próbki, nie ciągły pomiar; przerwy resetują czas trwania alarmu.'}
        row['thresholds']=DEFAULTS;row['active_incidents']=[k for k,v in state.items() if isinstance(v,dict) and v['active']]
        atomic(base/'reports/machine-telemetry-latest.json',row)
        from telegram_reports import send
        for name,status,start in events:
            store.notice(db,f'pressure:{name}:{status}:{start}','PRESSURE',lambda n=name,s=status:send('WAZUH — ZASOBY '+s+' '+n+'\n'+describe(row)[:3200]))
    return row

if __name__=='__main__':print(json.dumps({'time':run()['time']}))
