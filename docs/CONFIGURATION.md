# Konfiguracja

W repozytorium są wyłącznie puste lub wyłączone przykłady. Właściwe konfiguracje należą do `/etc/wazuh-auditor`, poza Git, root:root, tryb 600; katalog 700.

| Plik prywatny | Przykład / znaczenie |
|---|---|
| `indexer.json` | `examples/indexer.json.example`; lokalny Indexer TLS, konto `wazuh-auditor-ro` z minimalnym dostępem do odczytu wskazanego indeksu |
| `models.json` | Wybrana lista dostępnych modeli, limity RPM/TPM/RPD, wspólny circuit breaker; przykład domyślnie wyłączony |
| `gemini.key` | Klucz API, przykład jest pusty; nie umieszczaj go w kodzie ani repozytorium |
| `telegram.json` | Token nadawcy sprawozdań i prywatny czat |
| `approval-policy.json` | ID uprawnionych osób, ten sam czat, UID procesu bota, ścieżka bootstrapu i stan integracji |
| `pipeline.json` | Włącznik pętli audytora |
| `production-workflow.json` | Włącznik procesu wykonawczego; nie jest zgodą na konkretną zmianę |
| `ssh/lab_ed25519` | Dedykowany prywatny klucz laboratorium; brak w repozytorium |
| `ssh/lab_known_hosts` | Zweryfikowany publiczny klucz hosta sandboxa |

Przykładowe IP `192.0.2.15`, `192.0.2.44`, sieć `192.0.2.0/24`, konto `auditor-bot` i nazwy `ExampleApprovalBot` / `ExampleReportBot` są neutralnymi ustawieniami publicznej kopii. `scripts/configure_site.py` tworzy dostosowaną kopię poza katalogiem Git; nie przyjmuje haseł ani tokenów.

`examples/models.json.example` ma pustą listę modeli. Uzupełnij ją dopiero po weryfikacji rzeczywistej dostępności i limitów na własnym koncie. Wbudowane historyczne preferencje routera nie są gwarancją dostępu do tych modeli. Publiczny research jest ograniczony: do 5 rund, 10 źródeł i 6 wywołań na zadanie, w tym błędy. Główny model zużywa maksymalnie 4 próby; do 2 pozostają na niezależnego recenzenta. Wszystkie moduły współdzielą ai.lock i ai.db.

Lokalne prywatne próbki: domyślnie do 4 MiB / 4000 rekordów, do 8 na każdy Event ID 1/3/5, retencja 7 dni od zebrania i limit 32 MiB. Stare zdarzenie nie staje się bieżącym przez ponowne pobranie.

Gateway weryfikuje UID przez SO_PEERCRED i zapisuje decyzje SQLite FULL. Decyzja dotyczy hasha manifestu i raportu, użytkownika, czatu, wiadomości i nonce. Zgoda propozycji: do 4 h; przycisk wykonania: do 10 min; okno startu: do 30 min, ograniczone ważnością zgody propozycji. Zgoda jest jednokrotna.

Rzeczywiste wykonanie tworzy plik root-only w `/run/wazuh-auditor/releases/`, a potem go usuwa. Historyczna ręczna ścieżka `/etc/wazuh-auditor/production-release.json` nie jest potrzebna do zwykłej obsługi Telegram i nie została dołączona jako gotowa autoryzacja.
