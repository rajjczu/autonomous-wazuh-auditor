# Obsługa bota, panelu i raportów

## Co audytor robi sam

Czyta lokalne raporty i ograniczone próbki, tworzy zadania, ustala priorytety, sprawdza publiczne źródła oraz przygotowuje kandydaty z obsługiwanych szablonów. W sandboxie porównuje wyniki przed/po, wykonuje regresję i odtwarza stan bazowy. Nie interpretuje odpowiedzi modelu jako polecenia ani gotowej zgody produkcyjnej.

## Komendy Telegram

| Komenda | Odpowiedź |
|---|---|
| `/help`, `/start` | Możliwości bota i wyjaśnienie zgód |
| `/status` | Bieżąca praca, ostatni cykl, testy, ostatnie zlecenie i znane blokady |
| `/zadania` | Ustalenia i priorytety; nie jest to licznik ataków |
| `/historia` | Ostatnie zapisane działania |
| `/propozycje` | Przygotowane zmiany, korzyść, ryzyko i wyniki testów |
| `/decyzja` | Odczyt propozycji i zleceń produkcyjnych bezpośrednio z bazy przez gateway |
| `/raport` | Bieżące podsumowanie |
| `/produkcja` | Osobna wiadomość z przyciskiem wykonania |

Nazwy botów w źródłach są przykładami. Bot decyzji odbiera polecenia i przyciski; bot raportów wysyła sprawozdania. Można rozpoznać je po ustawionych w konfiguracji nazwach i linkach. Token, ID operatora i czat należy ustawić w plikach prywatnych. W jednym tokenie działa najwyżej jeden poller.

## Jak uruchomić zatwierdzoną zmianę

1. Przeczytaj propozycję: co znaleziono, zakres, korzyść, ograniczenia testu i ryzyko.
2. Zatwierdź wersję pod propozycją. To zapisuje decyzję o konkretnym hashu; nie wykonuje zmiany.
3. Wyślij `/produkcja` i przeczytaj nową wiadomość z listą plików, hashami i terminem.
4. Kliknij `Uruchom na produkcji`. Ta osobna zgoda obejmuje rzeczywiste wykonanie, także pierwsze, restart managera i rollback w razie błędu.
5. Poczekaj na wynik w tej samej rozmowie. Normalna obsługa nie wymaga kontaktowania się z Codex ani operatorem wykonującym polecenia ręcznie.

Propozycja jest ważna do 4 h. Drugi przycisk jest ważny do 10 min. Start musi nastąpić w oknie do 30 min po kliknięciu i przed wygaśnięciem zgody propozycji. Okna nie przedłuża zajęty sandbox ani dysk. Nowy raport lub wersja wymaga nowej zgody. Ponowne kliknięcie nie uruchamia ponownie wykorzystanej decyzji.

## Wynik i problemy

- `PENDING`: czeka na Twoją decyzję.
- `QUEUED`: zgoda zapisana; zlecenie oczekuje na proces wykonawczy lub blokadę innej operacji.
- `RUNNING`: sprawdzanie warunków; `APPLYING`: zużyto zgodę i trwa wykonanie.
- `DEPLOYED`: pliki, restart, zdrowie usług i kontrole zostały potwierdzone.
- `ROLLED_BACK`: błąd wykonania; poprzedni stan został potwierdzony po odtworzeniu.
- `BLOCKED`: niespełnione warunki; usuń przyczynę i złóż nową zgodę.
- `EXPIRED` / `CANCELLED`: zgoda wygasła lub operator anulował wykonanie przed startem.
- `RECOVERY_REQUIRED`: przerwana/niepewna operacja. Kolejne wdrożenia są zablokowane; operator sprawdza dzienniki, pliki, backup i managera.

Brak potwierdzenia wiadomości nie oznacza odrzucenia lub braku wykonania. Sprawdź `/decyzja` i panel. Potwierdzona decyzja dostaje zwykłą, trwałą wiadomość w rozmowie; z rozstrzygniętej wiadomości bot usuwa przyciski. Niejednoznaczna wysyłka wyniku jest oznaczana i nie jest ślepo duplikowana.

## Strona i sprawozdanie

Panel w przykładowym środowisku to `http://192.0.2.15:8788/`; po konfiguracji użyj własnego adresu. Odświeża widok co 30 s, serwer buforuje dane 15 s. Pokazuje daty pomiarów, aktywne i historyczne zadania, historię, kandydaty, testy, kolejkę wdrożeń i ostatnią gotowość produkcji. Jest tylko do odczytu w dozwolonym LAN i nie ma własnego logowania.

Sprawozdanie przychodzi codziennie 08:00 i 20:00 Europe/Warsaw. Zawiera ostatnie działania, stan, priorytety, objaśnienia, testy, propozycje, wdrożenia, blokady i link. Ważne zdarzenia są sprawdzane dodatkowo co około 2 min i deduplikowane. Dłuższy raport dzieli się na ponumerowane części.

Model może przygotować objaśnienia stałego publicznego słownika pojęć. Fakty środowiska są dołączane lokalnie. Opis modelu nie jest jego zdalną analizą prywatnych zdarzeń. Raport pokazuje datę i dostępność źródeł; stary wynik lub HOLD nie oznacza nowego zaliczonego testu.
