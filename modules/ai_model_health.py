"""Public model discovery, no prompts or private payload. Uses the shared AI lock."""
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

from auditor_common import BASE,atomic,locked,now

def check(base=BASE):
    sys.path.insert(0,str(base));import ai_worker as worker
    with locked(base/'database/ai.lock'):
        cfg=worker.config()
        result={'version':'2.5.0','time':now(),'status':'UNKNOWN','models':[],
                'limits_source':'Configured limits and shared rolling usage counters; provider quota console not available through model metadata.'}
        key=(worker.CONF/'gemini.key').read_text().strip()
        request=urllib.request.Request('https://generativelanguage.googleapis.com/v1beta/models?pageSize=1000',headers={'x-goog-api-key':key})
        try:
            with worker.OPENER.open(request,timeout=25) as response:raw=response.read(2*1024*1024+1)
            if len(raw)>2*1024*1024:raise ValueError('RESPONSE_TOO_LARGE')
            data=json.loads(raw)
            found={m['name'].removeprefix('models/'):m for m in data.get('models',[])}
            for m in cfg['models']:
                discovered=found.get(m['id'])
                result['models'].append({'id':m['id'],'discoverable':discovered is not None,
                                         'generate_content_supported':'generateContent' in (discovered or {}).get('supportedGenerationMethods',[]),
                                         'configured_rpm':m['rpm'],'configured_tpm':m['tpm'],'configured_rpd':m['rpd']})
            result['status']='VERIFIED_METADATA' if not data.get('nextPageToken') else 'PARTIAL_METADATA'
        except urllib.error.HTTPError as error:result['status']='HTTP_'+str(error.code)
        except Exception as error:result['status']=type(error).__name__
        atomic(base/'reports/ai-model-validation.json',result)
        return result

if __name__=='__main__':print(json.dumps(check()))
