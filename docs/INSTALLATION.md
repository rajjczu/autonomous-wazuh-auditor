# Instalacja i aktualizacja

Aktualny interfejs: [OPERATOR_FLOW_2_7.md](OPERATOR_FLOW_2_7.md). Bot obsługi rozwiązań ma Problemy/Propozycje i jedną zgodę wykonawczą. Osobny bot informacyjny dostarcza High/Critical i podatności.

Klienta `modules/auditor_bot.py` należy udostępnić jako root:root 0644 pod `/usr/local/lib/wazuh-auditor/auditor_bot.py`. Jeden poller na każdy z dwóch różnych tokenów. Jednostki `fast`, `inventory`, `references`, `documents` i `readiness` są w `deployment/`; ostatnia kontroluje gotowość co 10 minut bez wdrożenia i restartu Wazuh.

Środowisko jest istniejące: Ubuntu 24.04, Python 3.12, systemd, OpenSSH, rsync i SQLite z FTS5. Moduły produkcyjne korzystają z biblioteki standardowej. Raporty PDF wymagają `python3-reportlab` i `fonts-dejavu-core`. Paramiko służyło wyłącznie do operacji administracyjnych ze stacji roboczej.

Nie instalowano Indexera, Dashboardu ani Filebeat w sandboxie. Produkcyjny ruleset i usługi Wazuh nie są modyfikowane podczas instalacji audytora. Aktualizacja kodu wymaga kopii zmienianych plików, sprawdzenia bazowego SHA-256, kompilacji składni i zapisu atomowego. Instalator odrzuca niespodziewane pliki, symlinki i zmianę bazy.

Katalogi: `/opt/wazuh-auditor/modules`, `tests`, `docs`, `reports`, `database`, `proposals/candidates`, `data/private`. Konfiguracja: `/etc/wazuh-auditor`. Prywatny klucz laboratorium pozostaje na produkcji. Zaufane publiczne klucze hosta są w `ssh/lab_known_hosts`, aby SSH działało również pod ProtectHome.

Sandbox otrzymuje wyłącznie kod helpera i primitives, pliki rulesetu oraz sekcję ruleset. Nie otrzymuje produkcyjnych kluczy, certyfikatów, API ani client.keys. Helper sprawdza UID, hostname, IP i wersję przed operacją.

Drop-in Orchestratora zwiększa limit czasu do 1500 s i dopuszcza zapis do prywatnych danych, propozycji i eksportu metryk. Włączenie pipeline następuje dopiero po walidacji przez `/etc/wazuh-auditor/pipeline.json`. Jednostki recovery działają wyłącznie w sandboxie. Zewnętrzna poprawka bota i restart bota wymagają osobnej zgody.
