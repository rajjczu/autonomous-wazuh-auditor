"""Fixed private destinations: technical and alert bots. No arbitrary token/destination input."""
import json,urllib.request
from auditor_common import read_json
from approval_engine import NoRedirect,policy,security_token

def send_alerts(text):
    cfg=policy();token=security_token()
    request=urllib.request.Request('https://api.telegram.org/bot'+token+'/sendMessage',data=json.dumps({'chat_id':cfg['chat_id'],'text':text[:3900],'disable_web_page_preview':True}).encode(),headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.build_opener(NoRedirect()).open(request,timeout=30) as response:result=json.load(response)
    except Exception:raise RuntimeError('ALERT_CHANNEL_SEND_UNCERTAIN') from None
    if result.get('ok') is not True or result.get('result',{}).get('chat',{}).get('id')!=cfg['chat_id']:raise RuntimeError('ALERT_CHANNEL_SEND_UNCONFIRMED')
    return result['result']['message_id']
