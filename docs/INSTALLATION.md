# Instalacja i aktualizacja

## Wymagania

Kod rozwijano na Ubuntu 24.04, Python 3.12 i Wazuh 4.14.11 rc2. Zgodność z inną wersją Wazuh wymaga osobnych testów. Produkcja ma Manager, Indexer, Dashboard i Filebeat. Oddzielny sandbox ma wyłącznie Manager tej samej wersji. Wzorcowy sandbox: 2 vCPU, 2 GB RAM, 512 MB swap i 30 GB dysku.

Potrzebne są systemd, OpenSSH, rsync, git, narzędzia `timeout`, `nice`, `ionice`, SQLite z FTS5 i baza stref czasowych. Nie trzeba instalować bibliotek pip dla modułów audytora. Repozytorium nie instaluje samego Wazuh ani nie tworzy użytkownika Indexera.

## 1. Pobierz i sprawdź źródła

```bash
git clone https://github.com/rajjczu/autonomous-wazuh-auditor.git
cd autonomous-wazuh-auditor
python3 scripts/scan_publication.py .
TMPDIR=/dev/shm PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

Testy są syntetyczne i nie wymagają sekretów. Nie oznaczają wykonania testów integracyjnych na Twoich managerach.

## 2. Dostosuj kopię wdrożeniową poza Git

Domyślne adresy i nazwy botów są przykładami. Skrypt tworzy nową kopię; nie łączy się z serwerami ani nie zmienia konfiguracji Wazuh.

```bash
python3 scripts/configure_site.py \
  --production-ip ADRES_MANAGER \
  --sandbox-ip ADRES_SANDBOX \
  --allowed-network TWOJA_SIEC_CIDR \
  --production-host NAZWA_MANAGER \
  --sandbox-host NAZWA_SANDBOX \
  --operator-user auditor-bot \
  --approval-bot NAZWA_BOTA_DECYZJI \
  --report-bot NAZWA_BOTA_RAPORTOW \
  --output /tmp/wazuh-auditor-site
```

Zastąp nazwy drukowane wielkimi literami rzeczywistymi wartościami. Nie zatwierdzaj kopii środowiskowej w publicznym repozytorium. Alternatywnie przejrzyj i zmień wszystkie ustawienia środowiskowe ręcznie. Mechanizmy sprawdzania hostname, IP, wersji i certyfikatów mają pozostać włączone.

## 3. Zapisz kod i prywatne konfiguracje

W istniejącym wdrożeniu najpierw zabezpiecz jego kod, konfiguracje i stan na serwerze w miejscu dostępnym tylko dla administratora. Nie nadpisuj istniejących plików bez porównania hashy i sprawdzenia różnic.

Na nowej instalacji:

```bash
sudo install -d -m 0700 /opt/wazuh-auditor
sudo install -d -m 0700 /opt/wazuh-auditor/{modules,tests,docs,deployment,reports,database,proposals/candidates,backups,data/private,data/upstream,data/mitre}
sudo cp -a /tmp/wazuh-auditor-site/{modules,tests,docs,deployment} /opt/wazuh-auditor/
sudo install -m 0750 /tmp/wazuh-auditor-site/{ai_worker.py,audit_v04.py} /opt/wazuh-auditor/
sudo install -d -m 0700 /etc/wazuh-auditor /etc/wazuh-auditor/ssh
```

Utwórz pliki z tabeli w [CONFIGURATION.md](CONFIGURATION.md) na podstawie `examples/`. Wypełniaj wartości lokalnie przez `sudoedit`; nie podawaj sekretów w argumentach poleceń. Pozostaw `pipeline.enabled`, `models.enabled` i `production-workflow.enabled` wyłączone do zakończenia kontroli.

## 4. Przygotuj sandbox

Produkcyjny manager łączy się z sandboxem dedykowanym kluczem. Prywatny klucz zostaje wyłącznie w `/etc/wazuh-auditor/ssh/lab_ed25519` z trybem 600. `lab_known_hosts` zawiera zweryfikowany publiczny klucz hosta. Porównaj fingerprint z administratorem lub konsolą sandboxa; samo pobranie `ssh-keyscan` nie potwierdza tożsamości.

Z produkcji prześlij wyłącznie `modules/auditor_common.py` i `modules/sandbox_transaction.py` do `/opt/wazuh-lab/bin/`. Zainstaluj obie jednostki z `deployment/sandbox/` w `/etc/systemd/system/` sandboxa. Kod ma być własnością roota i nie może być zapisywalny przez użytkowników nieuprzywilejowanych.

Na sandboxie:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-lab-recovery.timer
```

Zweryfikuj połączenie z produkcji z `BatchMode=yes`, `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes` oraz `UserKnownHostsFile=/etc/wazuh-auditor/ssh/lab_known_hosts`.

Na produkcji rozpocznij od `modules/lab_sync.py plan`. `sync` kopiuje ruleset i może restartować wyłącznie sandbox; uruchamiaj je po sprawdzeniu planu i aktywnego watchdogu. Nie kopiuj API, certyfikatów, client.keys ani całego ossec.conf produkcji do laboratorium. Kod synchronizacji przenosi tylko wymagany zakres i sekcję ruleset.

## 5. Skonfiguruj bota i jednostki

Przykładowy użytkownik bota to `auditor-bot`; utwórz go jako konto usługowe. Instalowana kopia `modules/auditor_bot.py` i lokalny bootstrap mają być root:auditor-bot, tryb 750, w `/home/auditor-bot/wazuh_telegram_bot/`. Prywatny bootstrap utwórz z `examples/bot.py.example`, uzupełniając token i liczbowy identyfikator czatu. Katalog `auditor-state` jest własnością użytkownika bota, tryb 700. Źródła w `/opt/wazuh-auditor` pozostają root-only.

W `approval-policy.json` podaj UID z `id -u auditor-bot`, własne ID Telegram i ten sam prywatny czat. Gateway sprawdza UID socketu; bot sprawdza także nadawcę i rodzaj czatu. Token bota decyzji jest odczytywany lokalnie z jego bootstrapu. Bot raportujący ma oddzielne `telegram.json`.

Skopiuj potrzebne jednostki produkcyjne z `deployment/` do `/etc/systemd/system/`. Nie instaluj jednostek `deployment/sandbox/` na produkcji. Drop-in `orchestrator-2.5.conf` trafia do katalogu `wazuh-orchestrator.service.d/`; nie jest osobną usługą.

```bash
sudo systemd-analyze verify /etc/systemd/system/wazuh-auditor-approval.service /etc/systemd/system/wazuh-auditor-approval.socket /etc/systemd/system/wazuh-auditor-bot.service /etc/systemd/system/wazuh-auditor-production.service
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-auditor-approval.socket
sudo systemctl enable --now wazuh-auditor-bot.service
sudo systemctl enable --now wazuh-auditor-web.service
```

Zachowaj jednego pollera na token. Nie uruchamiaj starego bota równolegle z nowym. Panel wymaga dopasowania interfejsu, hostów HTTP, dozwolonej sieci i zapory; nie ma własnego logowania i służy do odczytu w LAN.

## 6. Uruchamiaj etapy oddzielnie

Sprawdź Indexer, raporty analityczne, `/help`, `/status`, `/decyzja`, sandbox, regresję oraz rollback. Dopiero potem włącz `pipeline.json` i odpowiednie timery analityczne. Moduły AI wymagają osobno zatwierdzonej listy modeli i limitów.

Włączanie `production-workflow.json` oraz `wazuh-auditor-production.timer` jest osobnym krokiem administracyjnym. Bez nowej, wersjonowanej zgody produkcyjnej kolejka pozostaje bezczynna. Zgoda na propozycję nie uruchamia samodzielnie wdrożenia. Po zmianach kodu lub zależności testów przeprowadź nowe testy kandydatów i uzyskaj nowe zgody.
