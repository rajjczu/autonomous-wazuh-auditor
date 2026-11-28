# Kontrola publikacji źródeł

Data przygotowania: 28 listopada 2026.

- Gitleaks 8.30.1: nie wykryto sekretów w przygotowanych źródłach. Narzędzie pobrano z oficjalnego release i sprawdzono sumę SHA-256 archiwum.
- Własna kontrola publikacji: brak wykrytych prywatnych adresów środowiska, ścieżek stanowiska, literalnych poświadczeń i niedozwolonych plików.
- Neutralne przykłady zastępują adresy sieci i nazwy operatora/botów. Dane środowiska nie zostały przeniesione do konfiguracji przykładowej.
- Wyłączono pliki kluczy, rzeczywiste konfiguracje, logi, próbki zdarzeń, bazy, zgody, raporty i backupy. Starszy hook bota poprzedniego projektu jest wyłączony z eksportu.
- Cały kod Python przeszedł kompilację składni. Sześć lokalnych testów kontroli publikacji i konfiguratora zakończyło się poprawnie.
- Oryginalny wariant Linux przeszedł wcześniej 139 testów. Publiczna kopia ma dodatkowe testy eksportu; jej pełny zestaw oraz skan historii są wykonywane przez workflow GitHub Actions. Nie należy utożsamiać historycznej próby sandboxa z testem własnego serwera.

Skanery podają ścieżkę i rodzaj problemu bez ujawniania dopasowanych wartości. Brak wykryć nie jest gwarancją braku wszystkich możliwych sekretów. Przed dodaniem nowych danych należy ponowić skan i sprawdzić historię Git.
