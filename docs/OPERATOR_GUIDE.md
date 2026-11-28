# Podgląd i sprawozdania

Panel: http://192.0.2.15:8788/ — wyłącznie w sieci lokalnej. Nie został opublikowany w Internecie. To podgląd bez przycisków zmieniających Wazuh. Odświeża dane co 30 sekund; serwer buforuje odczyt przez 15 sekund. Interfejs pokazuje daty pomiarów, aktualnie działającą usługę, kolejkę spraw, historię, testy, propozycje i status wysyłki sprawozdania.

Otwarte sprawy nie oznaczają liczby ataków. Zadania niewidoczne w ostatniej obserwacji są oznaczone oddzielnie od bieżących. Wynik zapisany w raporcie nie oznacza wykonania nowego testu w każdym cyklu. Zakończony cykl i bieżąca praca są pokazane osobno. Przy niedostępnej bazie lub starym raporcie panel pokazuje ostrzeżenie.

Sprawozdania wysyła @ExampleReportBot codziennie o 08:00 i 20:00 Europe/Warsaw (co 12 godzin, z uwzględnieniem lokalnej zmiany czasu). Zawierają bieżącą pracę, aktualność raportów, liczbę i objaśnienia spraw, wyniki ostatnich testów, ważne wpisy historii z 12 godzin, propozycje, ograniczenia oraz link do panelu. Dłuższy raport jest dzielony na ponumerowane wiadomości z zachowaniem limitu Telegrama.

Ważne błędy, nieprawidłowe odzyskiwanie sandboxa, sprawy P1 i nowe propozycje są wykrywane dodatkowo co około 2 minuty. Powtarzający się ten sam stan nie wysyła ponownie tej samej wiadomości. Po ustąpieniu i ponownym pojawieniu się problemu powiadomienie jest możliwe ponownie. Niejednoznaczny wynik wysyłki nie jest automatycznie ponawiany; receipt pokazuje SEND_UNCERTAIN, aby nie duplikować wiadomości.

## Dlaczego są dwa boty

Dotychczasowe powiadomienia mają token bota @ExampleReportBot. Istniejący proces odbierający decyzje należy do @ExampleApprovalBot. Zweryfikowano to metodą getMe, bez ujawniania tokenów. Wspólny odbiorca został potwierdzony przez użytkownika. Propozycje z przyciskami trafiają do @ExampleApprovalBot; sprawozdanie w bocie Wazuh zawiera wyraźny link do tej rozmowy. Nie uruchomiono drugiego pollera ani nie przeniesiono poświadczeń bota.

Na osobne polecenie użytkownika usunięto z aktywnego bota poprzednie funkcje SSH, pfSense, Proxmox, zdalnego terminala i administracji urządzeniami. Bot ma teraz nazwę wyświetlaną **Wazuh Auditor**, zachowując dotychczasowy adres @ExampleApprovalBot. Zarejestrowano menu w języku polskim i domyślnym. Stara klawiatura odpowiedzi jest usuwana przez /help i /start; stare callbacki nie wykonują dawnych działań.

Komendy: /start, /help, /status, /zadania, /historia, /propozycje, /decyzja, /raport, /produkcja. /decyzja czyta aktualną bazę przez lokalny gateway, bez bufora WWW. /produkcja przygotowuje osobną zgodę z przyciskiem „Uruchom na produkcji”. Dopiero kliknięcie tego drugiego przycisku kolejkuje rzeczywiste wdrożenie; dalsze wykonanie jest automatyczne. /help wyjaśnia zakres działania i różnicę między dwoma botami.

Po kliknięciu przycisku bot szybko potwierdza odebranie, a wynik zapisu przekazuje **zwykłą wiadomością pozostającą w rozmowie**. Po zapisanej decyzji usuwa przyciski z tej wiadomości. Przy timeout nie twierdzi, że propozycję odrzucono: kieruje do /decyzja. Ponowienie już zapisanej decyzji nie zmienia rekordu ani nie uruchamia wdrożenia.

Jeden istniejący wazuh-auditor-bot.service uruchamia mały bootstrap z dotychczasowymi BOT_TOKEN i CHAT_ID oraz kopię modułu auditor_bot.py. Autorytatywny moduł znajduje się w /opt/wazuh-auditor/modules. Bootstrap i moduł są root:auditor-bot 750; użytkownik procesu pozostaje auditor-bot. Stan offsetu i blokada pojedynczego pollera są w /home/auditor-bot/wazuh_telegram_bot/auditor-state (700). Usługa ma ProtectSystem=strict, ProtectHome=read-only i zapis dopuszczony tylko do tego katalogu stanu. Start jest potwierdzany faktycznym uruchomieniem i blokadą pollera, nie samym statusem „active”.

Przy dużej presji I/O pomocniczy offset jest zapisywany atomowo z fsync przez jeden wątek w tle, z najwyżej jedną najnowszą oczekującą wartością. Nie blokuje to odbioru kolejnych poleceń. Trwałość i jednokrotność zgód nadal zapewnia niezależny gateway oraz SQLite FULL. Opóźniony checkpoint offsetu nie upoważnia do ponownego użycia zgody. Raport wdrożenia tego mechanizmu: reports/telegram-bot-cursor-latest.json.

Kopia starego bota do rollbacku pozostaje wyłącznie w root-only backups/bot-cleanup-* na serwerze. Zawiera historyczną konfigurację poprzedniego projektu i nie wolno jej eksportować. Nie zmieniono tokenu ani odbiorcy. Raporty: telegram-bot-cleanup-latest.json, telegram-bot-profile-latest.json, telegram-auditor-live-test-latest.json. Nowe komendy i profil rejestrowane są przez oficjalny [Telegram Bot API](https://core.telegram.org/bots/api#setmycommands).

Telegram potwierdza przyjęcie wiadomości oraz ID i zgodność odbiorcy. Nie daje potwierdzenia przeczytania przez użytkownika. Pojedyncza wiadomość z przyciskami jest związana z konkretnym raportem, hashem i terminem. Po ponowieniu stare przyciski nie upoważniają nowej decyzji. Sama akceptacja nie uruchamia pierwszego wdrożenia produkcyjnego.

## Model i prywatność

Gemini przygotowuje proste polskie objaśnienia wyłącznie stałego, publicznego słownika pojęć. Nie otrzymuje wyników, liczników, nazw hostów, logów, XML, konfiguracji ani treści lokalnych zadań. Rzeczywiste fakty są dołączane deterministycznie na serwerze po odpowiedzi modelu. Cache jest oznaczony nazwą modelu; przy błędzie lub limitach używane są jawnie opisane lokalne objaśnienia. Wspólny ai.lock, liczniki i circuit breaker obowiązują również ten moduł; maksymalnie dwie próby dla wersji słownika.

## Usługi i komendy

```bash
sudo systemctl status wazuh-auditor-web.service
sudo systemctl list-timers --all 'wazuh-auditor-report*' 'wazuh-auditor-events*'
sudo python3 /opt/wazuh-auditor/modules/auditor_status.py
sudo python3 /opt/wazuh-auditor/modules/telegram_reports.py preview
sudo python3 /opt/wazuh-auditor/modules/telegram_reports.py now
sudo journalctl -u wazuh-auditor-report.service -u wazuh-auditor-events.service --since today
```

Raport ostatniej wysyłki: reports/telegram-report-latest.json. Stan deduplikacji: database/telegram-report-state.json. Objaśnienia modelu: reports/operator-explanations.json. Wynik sprawdzenia WWW: reports/operator-web-smoke-latest.json. Nie usuwać stanu wysyłki w celu rutynowego ponawiania, bo może to spowodować duplikaty.

Panel nasłuchuje tylko na 192.0.2.15:8788 i dopuszcza klientów z 192.0.2.0/24. Nie ma logowania użytkowników: odczyt agregatów jest dostępny w tej sieci. Nie przekierowywać tego portu do Internetu. Obsługiwane są wyłącznie stałe ścieżki GET/HEAD: /, /health, /api/status. POST/PUT/DELETE/PATCH są odrzucane. Serwer ma limit wątków, pamięci i CPU, ochronę systemd, brak capabilities i brak dostępu do sekretów, klucza SSH oraz /var/ossec. Nie serwuje plików z dysku na podstawie ścieżki żądania.

UFW dopuszcza wyłącznie TCP z 192.0.2.0/24 do 192.0.2.15:8788. Przed dodaniem reguły zapisano kopię user.rules i user6.rules w backups/operator-firewall-*. Dziennik: reports/operator-firewall-latest.json. Cofnięcie: `sudo ufw delete allow proto tcp from 192.0.2.0/24 to 192.0.2.15 port 8788`. Nie wyłączano zapory ani nie dodawano dostępu spoza LAN.

Powrót do poprzedniego stanu: zatrzymać i wyłączyć wyłącznie wazuh-auditor-web.service, wazuh-auditor-report.timer oraz wazuh-auditor-events.timer. Odtworzyć zmienione pliki audytora ze wskazanego backupu i wykonać daemon-reload dla cofniętych jednostek. Nie restartować z tego powodu produkcyjnych usług Wazuh ani istniejącego bota.


## Automatyczne wykonanie po osobnej zgodzie produkcyjnej

1. Zatwierdź aktualną propozycję przyciskiem pod opisem zmiany.
2. W tej samej rozmowie z @ExampleApprovalBot wyślij /produkcja.
3. Przeczytaj osobną wiadomość „ZGODA NA WYKONANIE W PRODUKCJI”. Pokazuje pliki, hash wersji i raportu oraz zgodę na restart managera i rollback. Przycisk jest ważny maksymalnie 10 minut; „Anuluj wdrożenie” niczego nie stosuje.
4. Kliknij „Uruchom na produkcji”. Ta czynność jest zgodą także na pierwsze wdrożenie. Bot zapisze kolejkę i pozostawi potwierdzenie w rozmowie.
5. W ciągu około 30–35 sekund od bezczynności proces wykonawczy sprawdzi zlecenie. Zapis na przeciążonym dysku może wydłużyć oczekiwanie. Jeżeli sandbox lub inne wdrożenie zajmuje wspólną blokadę, zlecenie czeka w kolejce bez przedłużania zgody. Start musi mieścić się w maksymalnie 30 minutach od kliknięcia oraz w ważności zgody na propozycję.
6. Proces sprawdza tożsamość hosta, aktualność testów i zależności, zgodność hashy/konfiguracji, stan czterech usług, poprawność konfiguracji i zasoby. I/O wait ponad 30% lub wolna pamięć poniżej 10% blokują wykonanie. Nie ponawia automatycznie zablokowanego zadania; po usunięciu powodu potrzebna nowa zgoda przez /produkcja.
7. Po sprawdzeniu zapisuje backup, atomowo zmienia wskazane pliki, sprawdza konfigurację, restartuje Wazuh Manager i potwierdza zdrowie usług, hashe oraz 7 syntetycznych testów SSH/pfSense w logtest. Po restarcie dopuszcza do trzech prób gotowości z odstępem 5 sekund; każda udana kontrola musi być kompletna i bez ostrzeżeń. Próby są zapisane w dzienniku. Przy błędzie odtwarza pliki, sprawdza konfigurację i restartuje manager ponownie.
8. Wynik przychodzi w tej samej rozmowie: WDROŻONO, COFNIĘTO, ZATRZYMANE, WYGASŁO lub WYMAGA SPRAWDZENIA. /decyzja odczytuje także zlecenia produkcyjne. Panel ma oddzielną sekcję wdrożeń; sprawozdanie 12h uwzględnia ich wyniki.

Stare akceptacje propozycji nigdy nie tworzą samodzielnie zgody produkcyjnej. Przycisk jest związany z nadawcą, rozmową, konkretną wiadomością, hashem kandydata, raportem i jedną zgodą na propozycję. Decyzja oraz zużycie zgody są transakcjami SQLite FULL. Tymczasowy plik autoryzacji jest root-only w /run/wazuh-auditor/releases i znika po zakończeniu. Nie powstaje stała zgoda zezwalająca na przyszłe zmiany.

Usługi: wazuh-auditor-production.service (oneshot) i wazuh-auditor-production.timer (30 s po zakończeniu poprzedniego uruchomienia). Konfiguracja włącznika: /etc/wazuh-auditor/production-workflow.json. Zlecenia: database/approvals.db, tabela production_requests. Wynik ostatniej operacji: reports/production-workflow-latest.json. Dzienniki plików: database/deployments/*.json; backupy: backups/deploy-*.

Po przerwaniu procesu w stanie RUNNING/APPLYING nie ma ślepego powtórzenia. Następny przebieg oznacza RECOVERY_REQUIRED i blokuje kolejne wdrożenia. Operator musi sprawdzić journal, hashe, backup i stan managera. Niejednoznaczny wynik wysyłki Telegram jest oznaczany SEND_UNCERTAIN, bez automatycznego duplikowania. Awaria komputera lub utrata zasilania podczas produkcyjnego zapisu nie została sprawdzona fizycznie; stan niepewny wymaga operatora. Rutynowa zgoda i prawidłowe wykonanie nie wymagają kontaktu z Codex.

Wyłączenie nowych wdrożeń: zatrzymać timer i ustawić enabled=false we wskazanym pliku konfiguracji. Nie zatrzymywać procesu w trakcie APPLYING bez diagnozy. Gateway i bot nie otrzymały zapisu do produkcyjnych plików Wazuh; tylko osobna usługa wykonawcza ma zapis do katalogów reguł i dekoderów.


Walidator Wazuh wymaga zapisu do własnego logs/ossec.log i pomocniczego etc/shared/ar.conf. Usługa ma wyjątki RW tylko dla tych dwóch plików, obok katalogów zatwierdzanych reguł/dekoderów. Nie uzyskała zapisu do ossec.conf ani innych konfiguracji. Ostatnia kontrola gotowości produkcji jest osobnym polem panelu i raportu: włączenie procesu nie oznacza zaliczenia tej kontroli. Znany brak wpisów MITRE blokuje rzeczywiste wdrożenie przed zapisem XML; nie dodano wyjątku omijającego błędy lub ostrzeżenia.
