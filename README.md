# Autonomous Wazuh Auditor

Audytor Wazuh: analiza lokalnych danych, kolejka zadań SOC, publiczny research AI, testy w izolowanym Managerze oraz kontrolowane wdrożenie po jednej jawnej zgodzie wykonawczej operatora w Telegramie.

To publiczna kopia kodu istniejącego projektu. Dane środowiska zastąpiono przykładami; konfiguracje są wyłączone. Repozytorium nie zawiera kluczy, tokenów, haseł, rzeczywistych logów, baz SQLite ani prywatnego rulesetu.

## Co robi

- Analizuje kondycję Wazuh, agentów, wolumen zdarzeń, telemetrię i pokrycie detekcji.
- Prowadzi zadania, priorytety i historię w SQLite. Duży wolumen zdarzeń nie jest automatycznie uznawany za fałszywe alarmy.
- Wysyła do modeli wyłącznie zweryfikowane publiczne materiały, ogólne klasy problemów i symboliczne wyniki narzędzi. Prywatne XML, logi, konfiguracje i dane urządzeń pozostają lokalne.
- Dobiera sprawdzenia i publiczne wyszukiwania na podstawie wyników, pamięta nieudane hipotezy i przyjmuje nowe identyfikatory zadań. Lokalny kompilator obsługuje usuwanie identycznych kopii dekoderów, źródłowo potwierdzone ujednolicenie nazw pól i oficjalne zamiany wycofanych technik MITRE. Każda zmiana wymaga rzeczywistych testów w sandboxie i potwierdzonego odtworzenia. Inne problemy kończą się wskazaniem brakujących dowodów lub zdolności wykonawczej.
- Rozdziela widoki **Problemy** i **Propozycje**. Pierwszy pokazuje wszystkie ustalenia; drugi wyłącznie gotowe, przetestowane zmiany. Jeden przycisk **Zatwierdź i wykonaj** uruchamia kolejkę wykonawczą; nie ma drugiej zgody.
- Sprawdza hashe, aktualność testów, stan usług i zasoby; wykonuje backup, walidację, restart managera, kontrolę detekcji i rollback przy błędzie.
- Udostępnia stronę podglądu w LAN, polecenia Telegram, raporty o 08:00 i 20:00 Europe/Warsaw oraz zagregowane metryki Zabbix.

## Przepływ

```mermaid
flowchart LR
  A[Raporty i lokalne dowody] --> B[Zadania i analiza]
  B --> C[Sprawdzenia i kandydat z typowanej operacji]
  C --> B
  B --> P[Publiczny research AI]
  C --> D[Sandbox: testy i rollback]
  D --> E[Gotowa propozycja]
  E --> F[Zatwierdź i wykonaj]
  F --> G[Kolejka i kontrole]
  G --> H[Backup, zmiana, restart i testy]
  H --> I[Wynik albo rollback]
```

## Aktualny interfejs 2.7

Bot obsługi rozwiązań ma układ **Problemy → Propozycje → Zatwierdź i wykonaj → wynik**. Osobny bot informacyjny przekazuje wyłącznie alerty High/Critical i podatności hostów; nie obsługuje zgód ani przycisków problemów. O 08:00 i 20:00 oba boty otrzymują różne sprawozdania zgodne z ich rolą. Szczegóły i oddzielne PDF są dostępne na żądanie. Niegotowe zmiany nie dostają przycisku. Reguły tłumiące wymagają potwierdzenia FP i testów.

[Instrukcja aktualnego przepływu](docs/OPERATOR_FLOW_2_7.md). Starsze opisy dwóch etapów zgody dokumentują poprzednią wersję; nie są bieżącym sposobem obsługi.

## Dokumentacja

[Adaptacyjny agent: działanie, limity i konfiguracja](docs/ADAPTIVE_AGENT.md).

[Opisy CVE, maszyny i zalecenia w kanale informacyjnym](docs/VULNERABILITY_NOTICES.md).

1. [Instalacja i aktualizacja](docs/INSTALLATION.md)
2. [Konfiguracja i poświadczenia](docs/CONFIGURATION.md)
3. [Obsługa Telegram i panelu](docs/OPERATOR_GUIDE.md)
4. [Operacje i cofnięcie zmian](docs/OPERATIONS.md)
5. [Architektura](docs/ARCHITECTURE.md)
6. [Testy i zakres potwierdzeń](docs/TESTING.md)
7. [Bezpieczeństwo publikacji](SECURITY.md)
8. [Ograniczenia i stan kodu](docs/PROJECT_STATUS.md)

## Szybkie sprawdzenie kodu

Na Linuxie, Python 3.12:

```bash
python3 scripts/scan_publication.py .
TMPDIR=/dev/shm PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

Wymagania systemowe: istniejący Wazuh, systemd, OpenSSH, rsync, git, SQLite z FTS5 i dane stref czasowych. Moduły wykonawcze korzystają z biblioteki standardowej Pythona. Windows umożliwia przygotowanie kopii i skanowanie; testy wymagające `fcntl` uruchamia się na Linuxie.

Nie uruchamiaj jednostek bez dostosowania środowiska i prywatnej konfiguracji. Wszystkie adresy z sieci `192.0.2.0/24` i `198.51.100.0/24` są przykładami. Historyczne narzędzie `legacy/auditor_v0_3.py` nie jest ścieżką automatycznego wdrażania.

## Licencja

Właściciel nie określił osobnej licencji na ponowne wykorzystanie tego kodu. Wazuh, modele, narzędzia i publiczne źródła upstream zachowują własne licencje; ich prywatne dane ani rulesety nie są dołączone.
