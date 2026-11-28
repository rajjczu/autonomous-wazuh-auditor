"""Technical notifications only. Routine summaries are reported every twelve hours."""
import json,urllib.request,urllib.error
from pathlib import Path
from auditor_common import BASE,read_json
import monitor_store
CONFIG=Path('/etc/wazuh-auditor/telegram.json')

def notify(component,message,severity='INFO',base=BASE):
    if severity.upper() in ('INFO','OK'):
        print('Routine summary retained in reports');return True
    cfg=read_json(CONFIG,16384)
    def deliver():
        from alert_intelligence import NoRedirect
        request=urllib.request.Request('https://api.telegram.org/bot'+cfg['bot_token']+'/sendMessage',data=json.dumps({'chat_id':cfg['chat_id'],'text':('WAZUH — TECHNIKA | '+component+'\n'+severity+'\n'+message)[:3900],'disable_web_page_preview':True}).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.build_opener(NoRedirect()).open(request,timeout=20) as response:result=json.load(response)
        if result.get('ok') is not True:raise RuntimeError('TELEGRAM_REJECTED')
    with monitor_store.connect(base) as db:status=monitor_store.notice(db,monitor_store.key('legacy',{'component':component,'severity':severity,'message':message}),'TECHNICAL',deliver)
    print('Notification:',status);return status in ('SENT','ALREADY_RECORDED')

if __name__=='__main__':
    import sys
    raise SystemExit(0 if notify(sys.argv[1],' '.join(sys.argv[3:]),sys.argv[2]) else 1)
