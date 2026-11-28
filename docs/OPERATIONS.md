# Operacje i odtwarzanie

## Bieżący odczyt

```bash
sudo systemctl list-timers --all 'wazuh-*'
sudo systemctl show wazuh-orchestrator.service -p Result -p ExecMainStatus
sudo python3 /opt/wazuh-auditor/modules/auditor_status.py
sudo python3 /opt/wazuh-auditor/modules/production_workflow.py status
sudo python3 /opt/wazuh-auditor/modules/telegram_reports.py preview
```

Orchestrator uruchamia decyzje, synchronizację zadań, wykonawcę dozwolonych analiz i pipeline. Jego cykl startuje zwykle 10 min po zakończeniu poprzedniego. Osobny proces produkcyjny sprawdza kolejkę co około 30–35 s; nie potrzebuje aktywnej sesji Codex.

## Testy i sandbox

```bash
sudo python3 /opt/wazuh-auditor/modules/lab_sync.py plan
sudo python3 /opt/wazuh-auditor/modules/lab_regression.py
sudo python3 /opt/wazuh-auditor/modules/candidate_test_engine.py IDENTYFIKATOR_KANDYDATA
sudo python3 /opt/wazuh-auditor/modules/deployment_engine.py sandbox-rehearsal IDENTYFIKATOR_KANDYDATA
```

Nie usuwaj blokad ani dzienników w celu wymuszenia testu. Wspólna blokada lab-controller zapobiega równoległej synchronizacji, testom i wdrożeniu. Niezależny watchdog sandboxa przywraca niezakończone operacje po wygaśnięciu dzierżawy. Sprawdza ją co około 30 s; standardowo dzierżawa ma 300 s, a dłuższe operacje 600 s.

## Wykonanie produkcyjne

Zatwierdź propozycję w bocie, wyślij `/produkcja`, przeczytaj drugą wiadomość i kliknij `Uruchom na produkcji`. Osobna zgoda obejmuje pliki konkretnej wersji, restart managera i rollback. Kolejka ponownie weryfikuje aktualność testów, tożsamość hosta, konfigurację, hashe, stan usług i zasoby.

I/O wait >30%, wolna pamięć <10%, ostrzeżenia lub błędy konfiguracji, brak MITRE w testach, zmienione hashe i nieważne zgody zatrzymują wykonanie. Zajęta blokada przed zużyciem zgody pozostawia zadanie w kolejce bez wydłużania okna. Inna blokada wymaga nowej zgody po usunięciu przyczyny.

Po restarcie wymagane są zdrowe usługi, prawidłowe hashe i 7 syntetycznych testów SSH/pfSense bez ostrzeżeń. Dopuszczone są do 3 prób gotowości co 5 s; wcześniejsze próby pozostają w dzienniku. Spadek alertów nie stanowi dowodu poprawy.

## Awaria

`ROLLED_BACK` oznacza potwierdzone odtworzenie, walidację, restart i hashe. `RECOVERY_REQUIRED` oznacza niepewną/przerwaną operację i blokadę kolejnych prób. Nie zamieniaj tego stanu na sukces ani nie usuwaj dzienników. Operator musi sprawdzić pliki, backup i managera. Brak potwierdzenia wysyłki wiadomości nie oznacza braku wykonania; odczytaj bazę przez `/decyzja` i panel.

Dzienniki: `database/deployments/*.json`; pliki poprzednie: `backups/deploy-*`; decyzje: `database/approvals.db`; wynik: `reports/production-workflow-latest.json`. Stan zgód i backupy nie należą do publicznego GitHuba.

Wyłączanie nowych zleceń: zatrzymaj `wazuh-auditor-production.timer` i ustaw `enabled=false` w prywatnej konfiguracji. Nie zabijaj działającej operacji APPLYING bez sprawdzenia jej stanu. Aktualizacja audytora i odtworzenie kodu nie wymagają samoczynnego restartu produkcyjnego Wazuh.

Zabbix odczytuje agregat `/var/lib/wazuh-auditor/metrics.json` z prawami root:zabbix 640, katalog 750. Dostarczone szablony wymagają osobnego importu i dopasowania; ich obecność w repozytorium nie oznacza uruchomionych alarmów Zabbix.
