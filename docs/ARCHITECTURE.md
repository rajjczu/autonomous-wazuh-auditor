# Architektura

Warstwy projektu:

| Warstwa | Moduły i odpowiedzialność |
|---|---|
| Odczyt | health, alert, noise, environment i gap intelligence; odczyt Indexera, plików i stanu usług |
| Zadania | decision_engine, task_manager, task_executor; priorytety, historia i dozwolone analizy |
| Research | ai_worker, ai_reviewer, research_dispatcher, knowledge_base, upstream_sync; publiczne źródła i wspólne limity |
| Dowody | raw_evidence_collector, logtest_parser, wazuh_xml; prywatne próbki i pełne porównanie pól |
| Kandydat | candidate_factory, candidate_generator, candidate_test_engine; deterministyczne zmiany i przypięte oczekiwania |
| Laboratorium | lab_controller, lab_integrity, lab_sync, lab_regression, sandbox_transaction; kontrola tożsamości, trwałe transakcje, dzierżawa i watchdog |
| Zgody | approval_engine, approval_gateway, auditor_bot; jeden poller, SO_PEERCRED, wersjonowane decyzje |
| Wykonanie | production_workflow, deployment_engine, deployment_checks; trwała kolejka, backup, atomowy zapis, restart i rollback |
| Podgląd | auditor_status, operator_web, telegram_reports, operator_explanations, zabbix_metrics |

Orchestrator jest sekwencyjną pętlą analiz. Wdrożenia obsługuje oddzielna, bardziej uprzywilejowana usługa; bot, gateway i strona nie otrzymują zapisu do produkcyjnych reguł/dekoderów.

Prywatne XML i logi nie są poleceniami. Odpowiedzi AI nie stają się wykonywanym kodem ani bezpośrednim patchem XML. Publiczne analizy są odrębne od lokalnej akceptacji prywatnej zmiany.

Sandbox ma własne backupy i dziennik w `/opt/wazuh-lab/auditor-transactions`. Zapis APPLYING poprzedza mutację. Synchronizacja ma fazy PREPARING, PREPARED, APPLYING, SYNCED_UNCOMMITTED i COMMITTED; brak commit pozwala na odtworzenie przez watchdog. Nagłe przerwanie procesu produkcyjnego blokuje następne próby do sprawdzenia stanu.

Telegram propozycji używa `wa:`. Osobna zgoda wykonawcza używa `wd:`. Do drugiej wiadomości przyciski dodawane są dopiero po trwałym związaniu jej ID w bazie. Zużycie konkretnej zgody propozycji i przejście zlecenia do APPLYING są jedną transakcją SQLite.

Panel ma tylko stałe ścieżki GET/HEAD `/`, `/health`, `/api/status`. Pokazuje agregaty i stany, nie pliki wskazane ścieżką użytkownika. Jest ograniczony do skonfigurowanej sieci LAN; brak mechanizmu logowania oznacza, że nie jest przeznaczony do publikacji w Internecie.
