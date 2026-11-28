# Konfiguracja

| Plik | Znaczenie |
|---|---|
| /etc/wazuh-auditor/models.json | Zweryfikowane identyfikatory w lokalnej allowliście, priorytety i limity routera |
| /etc/wazuh-auditor/gemini.key | Istniejący sekret API, odczytywany wyłącznie do uwierzytelnienia |
| /etc/wazuh-auditor/telegram.json | Dotychczasowy nadawca powiadomień |
| /etc/wazuh-auditor/approval-policy.json | Jawne ID zatwierdzających, czat, UID bota, ścieżka istniejącego źródła poświadczenia i stan integracji |
| /etc/wazuh-auditor/pipeline.json | enabled: przełącznik nowej pętli |
| /etc/wazuh-auditor/production-release.json | Osobna zgoda na konkretny pierwszy rollout, restart managera, rollback i okno maks. 30 min |
| /etc/wazuh-auditor/ssh/lab_ed25519 | Istniejący klucz SSH do laboratorium |
| /etc/wazuh-auditor/ssh/lab_known_hosts | Zaufany publiczny klucz hosta, StrictHostKeyChecking=yes |

Nie umieszczać sekretów w dokumentacji ani argumentach poleceń. Plik production-release.json nie jest tworzony automatycznie. Oprócz niego wdrożenie wymaga ważnej, jednorazowej decyzji z Approval Engine i niezmienionego SHA manifestu, raportu i konfiguracji.

Orchestrator korzysta z ProtectHome=tmpfs oraz pojedynczego BindReadOnlyPaths do istniejącego pliku bota. Udostępnia to konieczne źródło uwierzytelnienia w jego dotychczasowym miejscu, bez kopiowania poświadczeń i bez odsłaniania innych plików domowych. Mechanizm opisuje [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ProtectHome=).

Research: do 5 rund, 10 źródeł i 6 wywołań generatywnych na zadanie łącznie z błędami. Główny worker zużywa maksymalnie 4, zachowując 2 na inny model recenzenta. Dispatcher stosuje analogiczny podział. Wspólne liczniki RPM/TPM/RPD i circuit breaker są w ai.db. Limity konfiguracji nie są potwierdzeniem limitów przydzielonych przez dostawcę. Aktualna dostępność modeli znajduje się w raportach AI; nie zakładać działania wszystkich fallbacków.

Domyślnie kolektor: 4 MiB, 4000 rekordów, 8 przypadków na każdy Event ID 1/3/5. Prywatna retencja: 7 dni od zebrania, repozytorium do 32 MiB. Wiek zdarzenia i archiwum są przechowywane oddzielnie. Historyczne dane nie reprezentują bieżącego środowiska.
