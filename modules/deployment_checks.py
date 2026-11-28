"""Bounded synthetic logtest checks; wait for readiness without accepting warnings."""
import time
import detection_lab
import lab_regression

def run(runner=None,attempts=3,pause=5):
    kwargs={'runner':runner} if runner is not None else {}
    history=[]
    for attempt in range(attempts):
        rows=[lab_regression.normalize(detection_lab.run_case(case,**kwargs)) for case in detection_lab.CASES]
        rows.extend(lab_regression.normalize(detection_lab.run_sequence(case,**kwargs)) for case in detection_lab.correlation_cases())
        summary=[{'name':r['name'],'status':r['status'],'warning_count':len(r.get('warnings',[]))} for r in rows]
        history.append(summary)
        if len(rows)==7 and all(r['status']=='PASS' and not r.get('warnings') for r in rows):
            return {'status':'PASS','total':7,'passed':7,'warnings':0,'attempts':history,'scope':'Synthetic SSH and pfSense logtest checks; does not inject live alerts.'}
        if attempt+1<attempts:time.sleep(pause)
    raise RuntimeError('POST_RESTART_DETECTION_CHECKS_FAILED')
