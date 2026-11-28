# Architektura

Odczyty lokalnego Wazuh i Indexera zasilają analizy kondycji, telemetrię, podatności i zadania w SQLite. Dane środowiska i logi pozostają lokalne. Publiczny research modeli jest oddzielony od prywatnych dowodów; odpowiedź modelu nie staje się kodem ani XML.

`monitor_runner` uruchamia niezależne kontrole zasobów/alertów, inwentarza, źródeł i dokumentów. `telegram_reports` wysyła dwa różne sprawozdania: `operator_flow` do bota obsługi, `security_digest` do bota alarmowego. Typ dokumentu określa jego stałe miejsce dostarczenia.

Bot obsługi wywołuje gateway UNIX sprawdzający SO_PEERCRED. `single_action` przygotowuje tylko sprawdzone, gotowe zmiany. Callback `wr:` wiąże jedną zgodę z użytkownikiem, czatem, wiadomością, wersją, raportem i oknem czasowym. `production_workflow` przekazuje zlecenie uprzywilejowanemu workerowi. Zapis zgody i stan kolejki są trwałe przed uruchomieniem. Dawne interfejsy zgód pozostają częściowo dla zgodności wewnętrznej; nie są bieżącym sposobem obsługi Telegram.

Worker ponownie sprawdza hashe, testy, usługi i zasoby; tworzy kopię, zapisuje dziennik przed zmianą, waliduje, restartuje managera i testuje detekcje. Błąd powoduje rollback; przerwanie o nieznanym wyniku blokuje kolejne próby. Sandbox ma osobny dziennik, blokady, dzierżawę i niezależny watchdog.

`readiness_probe` wykonuje kontrolę konfiguracji, usług, siedmiu detekcji, ostrzeżeń MITRE i zasobów bez wdrożenia i restartu. Wynik nie zastępuje kontroli wykonywanych bezpośrednio przed zmianą.

Panel udostępnia wyłącznie stałe endpointy GET/HEAD z agregatami. Nie służy do publikacji w Internecie. Szczegółowe raporty hostów nie są publicznymi plikami HTTP.
