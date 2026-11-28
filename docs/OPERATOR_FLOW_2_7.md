# Jak teraz działa audytor

W bocie obsługi rozwiązań @ExampleReportBot są dwa podstawowe przyciski:

- **Problemy** — wszystkie wykryte sprawy. Każda ma opis problemu, wpływ i proponowany sposób rozwiązania. Są tu również sprawy jeszcze diagnozowane albo zablokowane.
- **Propozycje** — wyłącznie konkretne, przetestowane zmiany, które agent potrafi wykonać. Pod pełnym opisem jest **Zatwierdź i wykonaj** albo **Odrzuć**.

Jedno kliknięcie **Zatwierdź i wykonaj** uruchamia proces wykonawczy. Nie trzeba dodatkowo wpisywać `/produkcja`, drugi raz akceptować wersji ani pisać do Codex. Bot odsyła trwały wynik: **wykonano**, **cofnięto** lub **zatrzymano z podanym powodem**. Przed zapisem agent ponownie sprawdza stan; jeżeli zmienił się od przygotowania propozycji, bezpiecznie zatrzymuje zadanie.

Przycisk akceptacji jest związany z konkretnymi plikami, SHA-256 wersji, wynikami testów, Twoim kontem i wiadomością. Opis wyraźnie podaje zakres zmiany, restart managera i możliwość cofnięcia. Nie akceptuj dawnych przycisków z poprzedniego układu — zostały wyłączone.

## Rozdział botów

- [Obsługa rozwiązań — @ExampleReportBot](https://t.me/ExampleReportBot): Problemy, gotowe Propozycje, jedna zgoda wykonawcza, wyniki zmian i szczegóły techniczne.
- [Informowanie i alarmowanie — @ExampleApprovalBot](https://t.me/ExampleApprovalBot): alerty High/Critical oraz informacje i raporty o podatnościach hostów. Ten kanał nie obsługuje przycisków Problemy/Propozycje ani zatwierdzania zmian.

Zasada **Problemy → Propozycje → Zatwierdź i wykonaj → Wynik** obowiązuje w bocie obsługi rozwiązań. Kanał alarmowy dostarcza odrębne treści informacyjne. Poziom alertu i duża liczba zdarzeń nie potwierdzają ataku ani FP. Wyjątek tłumiący pojawi się w Propozycjach dopiero po zebraniu dowodów i testach zachowania istotnych detekcji.

## Powiadomienia i szczegóły

O 08:00 i 20:00 czasu polskiego bot obsługi podaje **problem → wpływ → proponowane rozwiązanie**. Kanał alarmowy podaje osobny raport High/Critical i podatności. Nowe High/Critical oraz nowe istotne podatności są dodatkowo zgłaszane pilnie. Raport nie wysyła sam przycisków zgody na stare, nierozwiązane sprawy.

Szczegóły wybierasz sam:

- `/problemy` — pełna lista ustaleń w bocie obsługi;
- `/propozycje` — tylko gotowe zmiany;
- `/maszyna` — CPU, iowait, RAM, swap, dysk, opóźnienia, kolejki i procesy;
- `/podatnosci` w bocie obsługi — zamówienie pełnego raportu host/CVE/pakiet/wersja/zalecenia, dostarczanego do kanału alarmowego;
- `/pdf` — raport problemów technicznych PDF w bocie obsługi; raport i pełny inwentarz podatności są dostarczane oddzielnie do kanału alarmowego;
- `/decyzja` — historia zgód i wykonania;
- `/historia`, `/status`, `/help` — historia, bieżąca praca i pomoc.

Panel: [Centrum pracy audytora](http://192.0.2.15:8788/).

## Co jest automatyczne

Co około minutę: pomiary maszyny oraz odczyt nowych alertów High/Critical. Serie są grupowane z podaniem liczby i hostów. Co godzinę: pełny inwentarz podatności oraz karty analizy powtarzalnych alertów. Co dobę: sprawdzenie i aktualizacja danych ATT&CK Enterprise/Mobile/ICS i katalogu CISA; istnieje także dobowa synchronizacja publicznych materiałów Sigma/SOCFortress. Wazuh aktualizuje natywny feed CTI według własnej konfiguracji; audytor odczytuje jego wyniki i nie instaluje sam poprawek systemowych na hostach.

Wysokie progi alarmowania o zasobach: CPU ≥95% przez 5 minut; iowait ≥95% przez 10 minut; dysk ≥98% zajętości z opóźnieniem ≥100 ms lub kolejką ≥4 przez 10 minut. Wolny RAM <5% przez 5 minut, zajęte miejsce ≥95% przez 5 minut. Przerwa pomiarów nie jest uznawana za ciągłe przeciążenie. Zajętość urządzenia to coś innego niż zajęte miejsce. Warunki bezpiecznego wdrożenia pozostają oddzielne i bardziej konserwatywne.

## Aktualny problem duplikatów

Powielone dekodery nadal są wykrywane. Wcześniejsze kliknięcia zapisały akceptację koncepcji, ale nie dowodzą wykonania zmiany. Gotowość jest sprawdzana na bieżąco: usługi, konfiguracja, detekcje, odczyt MITRE i zasoby. Niezaliczona kontrola blokuje wdrożenie. Dlatego ta sprawa pozostaje w **Problemach**, a nie w gotowych **Propozycjach**. Nie będzie kolejnej automatycznej prośby o akceptację co cztery godziny.

Nie wszystkie znalezione problemy mają gotowy bezpieczny wykonawca. Agent nie pokazuje przycisku dla naprawy, której jeszcze nie przygotował lub nie przetestował. Brak Propozycji oznacza brak gotowej zmiany, a nie brak problemów.

## Prywatność i utrzymanie

Klucze, tokeny, konfiguracja środowiska, raporty, inwentarze, bazy zgód i surowe logi nie należą do publicznego repozytorium. Dane hostów są łączone i opisywane lokalnie. PDF techniczny zawiera pełny spis duplikatów oraz problemy do rozwiązania. Oddzielny PDF podatności prezentuje 100 najpilniejszych wpisów; cały inwentarz jest w załączniku gzip JSON. Dokumenty są rozdzielone według ról kanałów.

Dostarczanie przez Telegram jest rezerwowane przed wysyłką. Niejednoznaczny wynik jest oznaczany SEND_UNCERTAIN i nie powoduje samoczynnego ponawiania. Kolejny raport można zamówić świadomie przez `/pdf`.

Źródło alertów używa pełnych, sprawdzonych odpowiedzi Indexera. Błąd nie przesuwa kursora. Pierwszy zakres obejmuje 15 minut, następne odczyty nakładają się o 120 sekund; starsze spóźnione zdarzenia mogą wymagać analizy historycznej.

Dwa procesy dotyczą dwóch różnych tokenów. Proces kanału alarmowego działa wyłącznie informacyjnie i ignoruje polecenia obsługi; właściwy monitoring i wysyłka alertów działają w niezależnym harmonogramie. Działają jako nieuprzywilejowany użytkownik i korzystają z lokalnego gatewaya sprawdzającego UID. Zgoda jest zapisywana atomowo i jednokrotnie. Kod audytora jest aktualizowany z kontrolą SHA-256 i prywatną kopią; rollback kodu nie może cofać historii ludzkich decyzji.
