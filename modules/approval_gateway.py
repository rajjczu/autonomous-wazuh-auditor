"""Systemd-activated local socket. The existing Telegram bot remains the only poller."""
import json
import os
import socket
import struct
import sys

import approval_engine
import production_workflow

def decision_response(result):
    messages={'APPROVED':'Zaakceptowano wersję. Wdrożenie wymaga osobnej zgody.',
              'REJECTED':'Odrzucono propozycję. Nie zostanie wdrożona.',
              'DEFERRED':'Odłożono decyzję. Nie uruchomiono wdrożenia.',
              'PRODUCTION_QUEUED':'Zgoda produkcyjna zapisana. Proces wykonawczy sprawdzi warunki i uruchomi wdrożenie automatycznie. Wynik otrzymasz w tej rozmowie.',
              'PRODUCTION_CANCELLED':'Anulowano wykonanie tej propozycji. Nie uruchomiono wdrożenia.'}
    status=result.get('status')
    return {**result,'status':messages[status],'decision_status':status} if status in messages else result

def error_response(error):
    if isinstance(error,approval_engine.DecisionAlreadyRecorded):
        messages={'APPROVED':'Zgoda jest już zapisana. Kolejne kliknięcie nic nie zmienia.',
                  'REJECTED':'Odrzucenie jest już zapisane. Tej decyzji nie zmieniono.',
                  'DEFERRED':'Odłożenie jest już zapisane. Tej decyzji nie zmieniono.'}
        return {'status':messages[error.status],'decision_status':error.status,'already_recorded':True,'reason_code':'DECISION_ALREADY_RECORDED'}
    messages={'APPROVAL_EXPIRED':'Termin decyzji wygasł. Użyj najnowszej propozycji.',
              'APPROVAL_REPLACED':'To starsza wiadomość. Użyj najnowszej propozycji.',
              'APPROVAL_CONSUMED':'Ta zgoda została już wykorzystana.',
              'APPROVAL_NOT_PENDING':'Ta propozycja nie oczekuje już na decyzję.',
              'UNAUTHORIZED_APPROVER':'Brak uprawnień do tej decyzji.',
              'UNAUTHORIZED_PEER':'Brak uprawnień do tej decyzji.',
              'UNBOUND_MESSAGE':'Przycisk nie pasuje do zapisanej propozycji.',
              'VERSION_CHANGED':'Wersja propozycji lub raportu zmieniła się. Wymagana nowa propozycja.',
              'TESTS_EXPIRED':'Wyniki testów straciły ważność. Potrzebny nowy test.',
              'PRODUCTION_WORKFLOW_DISABLED':'Proces wdrożeń jest wyłączony.',
              'PROPOSAL_APPROVAL_REQUIRED':'Najpierw zatwierdź aktualną propozycję. Potem użyj /produkcja.',
              'PRODUCTION_ALREADY_DECIDED':'Ta zgoda produkcyjna została już obsłużona. Sprawdź /decyzja.',
              'PRODUCTION_VERSION_CHANGED':'Zmieniła się wersja lub raport. Potrzebna nowa propozycja i zgoda.',
              'MANUAL_RECOVERY_REQUIRED':'Poprzednie wdrożenie wymaga sprawdzenia przez operatora. Nowe wykonania są zablokowane.',
              'PRODUCTION_CONFIGURATION_CHANGED_RETEST_REQUIRED':'Konfiguracja produkcyjna zmieniła się od testów. Wdrożenie zablokowane.'}
    code=str(error) if isinstance(error,ValueError) and str(error) in messages else 'GATEWAY_ERROR'
    return {'status':messages.get(code,'Błąd obsługi. Decyzja nie została potwierdzona; sprawdź panel.'),'reason_code':code,'error_type':type(error).__name__}

def handle(connection,uid,configured):
    if uid!=configured.get('bot_uid'):raise ValueError('UNAUTHORIZED_PEER')
    connection.settimeout(3)
    data=b''
    while b'\n' not in data:
        part=connection.recv(4096)
        if not part:break
        data+=part
        if len(data)>32768:raise ValueError('REQUEST_TOO_LARGE')
    request=json.loads(data)
    if request.get('query')=='decisions':return {**approval_engine.latest_decisions(),'production':production_workflow.view()}
    if request.get('query')=='production_offer':return production_workflow.offer_latest(configured=configured)
    data=request.get('callback_query',{}).get('data','')
    if isinstance(data,str) and data.startswith('wd:'):return production_workflow.handle_update(request,configured=configured)
    result=approval_engine.handle_update(request,configured=configured)
    return result or {'status':'NOT_HANDLED'}

def main():
    configured=approval_engine.policy()
    if int(os.environ.get('LISTEN_PID','0'))!=os.getpid() or int(os.environ.get('LISTEN_FDS','0'))!=1:raise ValueError('SOCKET_ACTIVATION_REQUIRED')
    listener=socket.socket(fileno=3)
    while True:
        connection,_=listener.accept()
        with connection:
            try:
                _,uid,_=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                result=decision_response(handle(connection,uid,configured))
            except Exception as e:
                result=error_response(e)
            print(json.dumps({'event':'approval_callback','decision_status':result.get('decision_status'),'reason_code':result.get('reason_code')}),flush=True)
            try:connection.sendall(json.dumps(result).encode()+b'\n')
            except OSError:pass

if __name__=='__main__':main()
