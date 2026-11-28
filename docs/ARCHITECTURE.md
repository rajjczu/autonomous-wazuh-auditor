# Architektura

```mermaid
flowchart LR
  A[Lokalne alerty i raporty] --> B[Decision Engine i tasks.db]
  B --> C[Diagnostyka lokalna]
  C --> D[Stałe publiczne tematy researchu]
  D --> E[Gemini oraz inny model reviewer]
  C --> F[Deterministyczny szablon kandydata]
  G[Prywatne historyczne full_log] --> F
  F --> H[Sandbox: baza, kandydat, regresja]
  H --> I[Obowiązkowy rollback i SHA-256]
  I --> J[Propozycja i decyzja człowieka]
  J --> K[Osobno autoryzowane wdrożenie]
  K --> L[Wielosygnałowy monitor skuteczności]
```

Istniejące moduły analityczne i timery zachowano. Orchestrator wykonuje kolejno decision_engine, task_manager, task_executor i pipeline. Odrębne timery obsługują health, alerty, szum, środowisko, luki, upstream, AI i niezależną recenzję. Wszystkie żądania generatywne korzystają ze wspólnego ai.lock i ai.db.

raw_evidence_collector czyta ograniczony ogon archiwum, zapisuje próbki poza raportami, a logtest_parser porównuje każdy rozpoznany klucz z faz 1–3. candidate_factory nie interpretuje odpowiedzi AI jako XML. candidate_test_engine używa istniejących detection_lab runnerów i wspólnego lab-controller.lock.

Produkcja ma dziennik `database/candidate-transactions/`. Sandbox posiada odrębny trwały dziennik i backupy w `/opt/wazuh-lab/auditor-transactions/`. Krótkie zdalne operacje chroni osobna blokada. Watchdog systemd działa niezależnie od procesu SSH i przywraca niezakończone operacje po wygaśnięciu dzierżawy. Synchronizacja ma osobne fazy PREPARING, PREPARED, APPLYING, SYNCED_UNCOMMITTED, COMMITTED. Brak commit oznacza potrzebę rollbacku.

approval_engine wiąże decyzję z hashem manifestu i raportu, użytkownikiem, czatem, wiadomością oraz nonce. Gateway UNIX sprawdza SO_PEERCRED. Istniejący bot przekazuje tylko callbacki wa:, a nie uruchamia drugiego pollingu. Stan wdrożenia poprawki bota jest jawny w PROJECT_STATUS.md.
