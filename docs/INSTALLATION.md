# Instalacja i aktualizacja

Aktualny interfejs i wdrożenie dwóch botów: [OPERATOR_FLOW_2_7.md](OPERATOR_FLOW_2_7.md). Klienta bota należy skopiować jako root:root 0644 do `/usr/local/lib/wazuh-auditor/auditor_bot.py`. Należy uruchomić dokładnie jeden poller dla każdego z dwóch różnych tokenów. Nowe timery są w `deployment/wazuh-auditor-{fast,inventory,references,documents}.{service,timer}`. Raporty PDF: systemowe `python3-reportlab` oraz `fonts-dejavu-core`.


Środowisko jest istniejące: Ubuntu 24.04, Python 3.12, systemd, OpenSSH, rsync i SQLite z FTS5. Moduły produkcyjne korzystają z biblioteki standardowej; PDF wymaga dodatkowo pakietu ReportLab i fontów DejaVu. Paramiko służyło wyłącznie do operacji administracyjnych ze stacji roboczej.

Nie instalowano Indexera, Dashboardu ani Filebeat w sandboxie. Produkcyjny ruleset i usługi Wazuh nie są modyfikowane podczas instalacji audytora. Aktualizacja kodu wymaga kopii zmienianych plików, sprawdzenia bazowego SHA-256, kompilacji składni i zapisu atomowego. Instalator odrzuca niespodziewane pliki, symlinki i zmianę bazy.

Katalogi: `/opt/wazuh-auditor/modules`, `tests`, `docs`, `reports`, `database`, `proposals/candidates`, `data/private`. Konfiguracja: `/etc/wazuh-auditor`. Prywatny klucz laboratorium pozostaje na produkcji. Zaufane publiczne klucze hosta są w `ssh/lab_known_hosts`, aby SSH działało również pod ProtectHome.

Sandbox otrzymuje wyłącznie kod helpera i primitives, pliki rulesetu oraz sekcję ruleset. Nie otrzymuje produkcyjnych kluczy, certyfikatów, API ani client.keys. Helper sprawdza UID, hostname, IP i wersję przed operacją.

Drop-in Orchestratora zwiększa limit czasu do 1500 s i dopuszcza zapis do prywatnych danych, propozycji i eksportu metryk. Włączenie pipeline następuje dopiero po walidacji przez `/etc/wazuh-auditor/pipeline.json`. Jednostki recovery działają wyłącznie w sandboxie. Zewnętrzna poprawka bota i restart bota wymagają osobnej zgody.
