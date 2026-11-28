# Operacje

```bash
sudo systemctl list-timers --all 'wazuh-*'
sudo systemctl show wazuh-orchestrator.service -p Result -p ExecMainStatus -p TimeoutStartUSec
sudo python3 /opt/wazuh-auditor/modules/lab_sync.py plan
sudo python3 /opt/wazuh-auditor/modules/lab_regression.py
sudo python3 /opt/wazuh-auditor/modules/decoder_intelligence.py
sudo python3 /opt/wazuh-auditor/modules/zabbix_metrics.py
```

Testy kandydatów i synchronizacja współdzielą `/opt/wazuh-auditor/database/lab-controller.lock`. Nie uruchamiać ich równolegle z ręczną edycją sandboxa. Polecenie `lab_sync.py sync` może restartować wyłącznie sandbox; wymaga braku nierozliczonej transakcji. Brak różnic nie powoduje restartu.

```bash
sudo python3 /opt/wazuh-auditor/modules/candidate_test_engine.py KANDYDAT_ID
sudo python3 /opt/wazuh-auditor/modules/deployment_engine.py sandbox-rehearsal KANDYDAT_ID
sudo python3 /opt/wazuh-auditor/modules/deployment_engine.py plan KANDYDAT_ID
```

Rehearsal przeprowadza również kontrolowany restart managera sandboxa i ponowne przeładowanie stanu bazowego po rollbacku. Pętla nie uruchamia deploy na produkcji. Podczas nowego testu poprzednia zgoda przestaje pasować do raportu. Decyzje Telegram mają ważność 4 h i nie mogą być użyte ponownie.

Po przerwaniu kontrolera nie usuwać dzienników i backupów. Watchdog sandboxa sprawdza dzierżawę co około 30 s, po starcie maszyny po 60 s. Zwykła dzierżawa to 300 s; dłuższe operacje synchronizacji i restartu mają 600 s. Przy RECOVERY_FAILED pętla zatrzymuje nowe operacje laboratoryjne i raportuje problem. Odtworzenie musi zakończyć się identycznym snapshotem oraz działającym managerem.

Metryki są dostępne dla Zabbix przez `/var/lib/wazuh-auditor/metrics.json` (root:zabbix, 640; katalog 750). Agent może odczytać je standardowym vfs.file.contents bez nowych UserParameter i bez restartu agenta. Import szablonu serwerowego opisuje PROJECT_STATUS.md.
