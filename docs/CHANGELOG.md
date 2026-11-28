# Zmiany

## 2.5.0 — kontynuacja 27 listopada 2026

- Dodano Raw Evidence Collector 2.4.5 z odczytem ograniczonego ogona archiwum, historyczną etykietą, SHA-256 i prywatną retencją.
- Dodano parser składni Wazuh, rozpoznający wielokrotne korzenie, tekst regex oraz komentarze z podwójnym myślnikiem; bez zmian fabrycznych plików.
- Dodano Decoder Intelligence i deterministyczny szablon usuwania 58 identycznych definicji.
- Dodano trwałe transakcje kandydatów i synchronizacji, niezależny watchdog, porównanie wszystkich pól oraz obowiązkowy rollback.
- Rozszerzono generator o ostrożną klasyfikację surowych dowodów; nie generuje tłumienia przy niepewności.
- Dodano Approval Engine, gateway lokalny, przygotowany hook istniejącego bota oraz wersjonowaną, jednorazową zgodę.
- Dodano osobne blokady pierwszego wdrożenia produkcyjnego, próbę wdrożenia w sandboxie, monitor wielosygnałowy i eksport metryk Zabbix.
- Zachowano istniejące moduły i bazy. Orchestrator otrzymał krok pipeline, Task Manager historię kandydatów, a SSH jawny plik zaufanych kluczy hosta.
- Poprawiono DestinationIp w profilu sieciowym. Usunięto lokalny status MITRE z payloadów AI i zachowano budżet dla niezależnego modelu.

Stan zastosowania zmian, rzeczywiste wyniki i blokady: PROJECT_STATUS.md. Ten changelog nie stanowi deklaracji zakończenia testów lub zgody na produkcyjny rollout.
