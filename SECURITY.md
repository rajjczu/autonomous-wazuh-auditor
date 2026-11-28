# Bezpieczeństwo kodu i publikacji

## Co jest publikowane

Kod audytora, syntetyczne testy, jednostki usług, przykłady konfiguracji bez wartości sekretów i dokumentacja. Publiczne adresy przykładów nie wskazują instalacji właściciela.

## Czego nie wolno dodawać

Kluczy SSH/TLS, tokenów Telegram/GitHub/Google, haseł, `.env`, rzeczywistych konfiguracji, plików client.keys, certyfikatów prywatnych, baz SQLite, zgód, nonce, raportów prywatnych, próbek full_log, surowych logów, aktywnych manifestów kandydatów ani backupów. `.gitignore` pomaga uniknąć błędu, ale nie jest kontrolą bezpieczeństwa już śledzonych plików.

Przed publikacją uruchom `python3 scripts/scan_publication.py .` i niezależny Gitleaks. Skanuj także historię Git. Wyniki skanera zapisuj z redakcją sekretów. Wykrycie sekretu wymaga usunięcia go z publikowanych treści; jeżeli został już ujawniony, usuń go także z historii i unieważnij u dostawcy. Samo usunięcie bieżącego pliku nie cofa ujawnienia.

Skrypt lokalny kontroluje typy sekretów, prywatne sieci, prywatne ścieżki stanowisk i niedozwolone pliki. Nie jest dowodem braku wszystkich możliwych danych wrażliwych; publikację dodatkowo przegląda się ręcznie i niezależnym skanerem. Po dostosowaniu środowiska trzymaj taką kopię poza publicznym katalogiem Git.

## Granice wykonania

Model otrzymuje tylko publiczne materiały. Prywatne logi i XML pozostają lokalne. Proces wykonawczy wymaga świeżej zgody związanej z konkretną wersją; nie uruchamia poleceń z komunikatu AI. Utrata potwierdzenia, uszkodzony hash, brak detekcji lub niepewny stan zatrzymują operację.

Prywatną konfigurację przechowuj poza Git jako root-only. W produkcji zachowaj weryfikację TLS oraz kluczy hosta SSH. Panel jest wyłącznie do odczytu w zaufanym LAN. Nie wystawiaj go bezpośrednio do Internetu.

Zgłoszenia zawierające sekret lub prywatne zdarzenia przekazuj właścicielowi prywatnym kanałem, bez publikowania ich w publicznym issue.
