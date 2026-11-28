# Przebudowa audytora — wersja 2.6

## Codzienne korzystanie

- Bot techniczny: raporty, zasoby, kolejki, powielone dekodery, podatności oraz decyzje. Polecenia: `/help`, `/maszyna`, `/podatnosci`, `/pdf`, `/status`, `/zadania`, `/historia`, `/propozycje`, `/decyzja`, `/odnow`, `/produkcja`.
- Bot alertów: wyłącznie powiadomienia o poziomach High (12–14) i Critical (15+). Serie zdarzeń są grupowane z zachowaniem liczby i podziału host/reguła. Sam poziom nie dowodzi włamania.
- Sprawozdanie zbiorcze: codziennie 08:00 i 20:00, Europe/Warsaw.
- Panel LAN: dane agregowane, zasoby i historia. Szczegóły podatności oraz dokumenty nie są udostępniane przez publiczne endpointy HTTP; są przekazywane do skonfigurowanej rozmowy Telegram.

## Co i kiedy pracuje

| Kontrola | Częstotliwość | Wynik |
|---|---|---|
| Zasoby i alerty | 60 s po zakończeniu poprzedniej kontroli | Pomiar, historia 7 dni, powiadomienia o incydentach |
| Podatności i karty FP | Co godzinę | Pełny inwentarz Wazuh, zmiany, opisy i zalecenia |
| ATT&CK Enterprise/Mobile/ICS i CISA KEV | Co 24 h | Walidacja, atomowa wymiana danych audytora, zachowanie poprzedniej wersji |
| Sigma i SOCFortress | Istniejący harmonogram dobowy | Publiczna baza badawcza; brak automatycznego wdrażania reguł |
| Dokumenty | Co 5 min | PDF przy nowym ustaleniu lub `/pdf`; bez ponownej wysyłki niezmienionej sprawy |

Zadania są oddzielnymi usługami systemd. Wolny odczyt podatności nie blokuje pętli alertów. Błędy źródeł są zapisane w `monitor-*-latest.json`; stare dane zachowują datę pomiaru. Brak nowych alertów nie oznacza braku zagrożeń.

## Zasoby i progi

Pomiar obejmuje CPU bez iowait, iowait, load, liczbę rdzeni, RAM i swap, zajętość i wolne miejsce, IOPS, transfer, opóźnienie i kolejkę urządzenia przechowującego Wazuh, presję PSI oraz procesy i kolejki Wazuh. Nazwy procesów są czytane bez linii poleceń i środowiska procesu.

- CPU: co najmniej 95% przez 5 minut.
- Iowait: co najmniej 95% przez 10 minut.
- Dysk: co najmniej 98% zajętości urządzenia oraz średnie opóźnienie co najmniej 100 ms lub kolejka co najmniej 4, przez 10 minut.
- RAM: dostępne mniej niż 5% przez 5 minut.
- Miejsce: zajęte co najmniej 95% przez 5 minut.
- Powrót do normy: 5 minut poprawnych kolejnych obserwacji. Przerwa pomiarów ponad 180 s resetuje czas trwania, nie jest uznawana za dowód ciągłego przeciążenia.

To pomiary punktowe; prędkości i średnie dotyczą podanego czasu próbki. Zajętość dysku jest czymś innym niż zajęte miejsce. Procesy mogą mieć ponad 100% CPU względem jednego rdzenia. Oddzielne warunki bezpiecznego wdrożenia pozostają bardziej konserwatywne i nie są obchodzone.

## Powielone dekodery i zgody

Tożsamość powiadomienia wynika z treści zmiany, nie z daty raportu albo nowych próbek. Ta sama sprawa nie otrzymuje kolejnego zaproszenia co 4 godziny. Historia wcześniejszej akceptacji pozostaje zapisana, lecz wygasła akceptacja nie upoważnia do późniejszego wdrożenia.

`/odnow` jest świadomym ponowieniem aktualnej propozycji; wymaga ważnych testów. Po akceptacji `/produkcja` przygotowuje osobny przycisk wykonawczy związany z wersją i oknem. Kontrole MITRE, testów, hashy i zasobów nadal mogą zatrzymać wykonanie. **Akceptacja, zablokowane wykonanie i udane wdrożenie są różnymi stanami.**

PDF podaje nazwy dekoderów, pliki, indeksy bloków, parent, pola, SHA-256, zakres i ryzyka oraz historię zgód. Identyczne definicje nie dowodzą duplikacji alertów ani zysku wydajności.

## Powtarzalne alerty i FP

Karta zawiera regułę, plik, liczbę, hosty, poziomy, dostępny profil, potomne detekcje, wymagany zakres wyjątku oraz testy dodatnie i ujemne. High/Critical i ich zależności blokują automatyczne tłumienie. Liczność i powtarzalny GUID nie potwierdzają FP.

Brak stabilnych pól lub potwierdzenia FP oznacza wstrzymanie XML, nie wygenerowanie szerokiego wyjątku. Wymagane są autentyczne próbki, potwierdzenie właściciela oraz testy zachowania istotnych detekcji. Reguły nie są zmieniane automatycznie.

## Podatności

Źródłem jest pełny indeks stanów podatności Wazuh, nie tylko alerty o zmianach. Połączenie jest lokalne, TLS sprawdzany; istniejący certyfikat klienta pozostaje na serwerze. Moduł korzysta wyłącznie ze stałych endpointów odczytu i czyszczenia własnego kontekstu wyszukiwania. Nie zmienia uprawnień Indexera.

Raport pokazuje host, CVE, pakiet, wersję, CVSS, opis dostawcy, warunek przypisania, biuletyn i zalecenia. CISA KEV podnosi priorytet znanych wykorzystań. Nie zgaduje wersji naprawionej, jeśli rekord jej nie zawiera. PDF prezentuje 100 najpilniejszych wpisów; pełne dane są w załączniku `vulnerability-inventory-latest.json.gz`. Liczby wpisów pakietów i różnych CVE są rozdzielone.

Natywny CTI aktualizuje Wazuh według swojej konfiguracji. Aktualizacja odniesień audytora nie oznacza modyfikacji `mitre.db`. Aktualizacje pakietów systemowych i hostów wymagają odrębnego planu oraz zgody. Po naprawie należy odświeżyć inwentarz i potwierdzić wynik. Zniknięcie wpisu może wynikać także z przeklasyfikowania.

## Ograniczenia dostarczania

Wiadomość jest rezerwowana trwale przed wysyłką, aby restart lub niejednoznaczna odpowiedź Telegrama nie wywołały lawiny duplikatów. `SEND_UNCERTAIN` oznacza brak potwierdzenia; takiej wiadomości agent sam nie ponawia. Operator może świadomie zlecić kolejny raport przez `/pdf`.

Pierwszy odczyt alertów obejmuje ostatnie 15 minut. Kolejne odczyty nakładają się o 120 s; po awarii nadrabiają po maksymalnie godzinie na cykl. Błąd lub niepełny wynik nie przesuwa kursora. Zdarzenia opóźnione ponad 120 s mogą wymagać analizy historycznej. Potwierdzenie Telegram API nie dowodzi przeczytania wiadomości.

## Instalacja i kopie

Wymagane: Linux, Python 3.12, ReportLab i fonty DejaVu; pozostałe moduły używają biblioteki standardowej. Przed aktualizacją sprawdź SHA-256 aktualnych plików i wykonaj prywatną kopię. Pliki usług są w `deployment/wazuh-auditor-{fast,inventory,references,documents}.{service,timer}`. Poller działa jako dotychczasowy nieuprzywilejowany użytkownik. Jego jedyny klient jest kopiowany do `/usr/local/lib/wazuh-auditor/auditor_bot.py` jako plik root:root 0644; sekret uzyskuje w RAM przez lokalny socket sprawdzający UID. Nie uruchamiaj drugiego pollera tego samego tokenu.

Po instalacji uruchom testy jednostkowe, sprawdź systemd, raporty źródeł i daty pomiarów, oba boty, `/help`, `/maszyna`, `/pdf`. W razie rollbacku przywróć odpowiadającą kopię kodu i jednostek audytora; nie cofaj ani nie nadpisuj baz decyzji. Nie restartuj usług Wazuh jako części aktualizacji samego audytora.

Do GitHuba należą wyłącznie kod i przykłady. Raporty, inwentarze, stan, logi, klucze, konfiguracja środowiska i kopie produkcyjne pozostają prywatne.
