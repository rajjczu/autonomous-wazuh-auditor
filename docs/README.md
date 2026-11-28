# Autonomous Wazuh Auditor

Kontynuacja istniejącego wdrożenia, wersja modułów integracyjnych 2.5.0. Produkcja: Wazuh 4.14.11 rc2 na 192.0.2.15; izolowany Manager na WazuhSandbox 192.0.2.44. Nie jest to nowe wdrożenie od zera.

Audytor analizuje lokalne raporty, prowadzi zadania SQLite, bada publiczne źródła przez istniejący router Google AI Studio i deterministycznie przygotowuje prywatne kandydaty. Kandydat przechodzi testy w sandboxie oraz obowiązkowy rollback. Automatyzacja nie wdraża produkcyjnego rulesetu.

Aktualne wyniki i niewykonane kontrole opisuje PROJECT_STATUS.md. Raporty HOLD oznaczają brak spełnienia warunków, nie sukces. Pierwszy szablon usuwa wyłącznie 58 kanonikalnie identycznych definicji Sysmon z local_decoder.xml; pozostawia ich drugą kopię i wszystkie niezwiązane definicje.

Prywatne XML, full_log, adresy, nazwy hostów i konfiguracje nie są przesyłane do Gemini. Ocena konkretnego prywatnego kandydata pozostaje u człowieka. Mniejsza liczba alertów nie jest samodzielnym dowodem skuteczności.

Punkt wejścia: `modules/orchestrator.py`. Nie używać legacy `auditor.py --apply` jako automatycznej ścieżki wdrożenia. Kod i konfiguracja audytora: root; surowe próbki 700/600. Zabbix otrzymuje wyłącznie zagregowany JSON operacyjny.
