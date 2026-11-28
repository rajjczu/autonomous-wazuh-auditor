# Rozwiązywanie problemów

| Stan | Interpretacja i działanie |
|---|---|
| HOLD / LAB_BUSY | Nie ma sukcesu; sprawdzić blokadę, dziennik i odzyskiwanie. Nie uruchamiać drugiej modyfikacji sandboxa. |
| UNPARSED_OUTPUT_LINE / MISSING_PHASE | Parser nie rozpoznał pełnego wyniku. Poprawić parser na prywatnym wyniku testu; nie pomijać linii, aby uzyskać PASS. |
| PRODUCTION_BASELINE_CHANGED | Wygenerować i przetestować nową wersję; stare zatwierdzenie jest nieważne. |
| RECOVERY_FAILED / ROLLBACK_UNCONFIRMED | Zachować backup i dziennik. Nowe testy zablokowane; przywrócenie wymaga pełnych hashy i kontroli działania. |
| FIRST_PRODUCTION_DEPLOYMENT_NOT_AUTHORIZED | Zamierzona blokada, nie awaria. Sama zgoda Telegram nie upoważnia pierwszego rollouta. |
| STAGED_NOT_ENABLED | Nowa pętla ma enabled=false do zakończenia walidacji. |
| HOLD_EXTERNAL_BOT_PATCH_APPROVAL_REQUIRED | Brak zatwierdzonej poprawki zewnętrznego bota. Nie uruchamiać nowego pollera. |
| SEND_UNCERTAIN | API mogło przyjąć wiadomość. Nie ponawiać automatycznie przed audytem, aby uniknąć duplikatów. |
| HTTP_429 / model blocked | Zachować kolejkę; współdzielony circuit breaker i limity uwzględniają nieudane próby. |
| Zabbix UNAVAILABLE | Sprawdzić wiek JSON, grupę zabbix i standardowy klucz vfs.file.contents; nie wyświetlać konfiguracji TLS/PSK. |

Produkcja ma bardzo wysoki I/O wait. Nie uruchamiać benchmarków, nie skanować dużych archiwów ani całych indeksów. Raporty atomic/fsync mogą zapisywać się długo. Próbki raw są pakowane w jeden prywatny JSONL oraz manifest, aby ograniczyć liczbę commitów dyskowych.

Ostrzeżenia MITRE produkcji wymagają osobnej diagnostyki i zgody na ewentualny restart lub limity. Nie przenosić automatycznie wcześniejszej poprawki nofile z sandboxa. Włączenie globalnego archives/logall nie jest elementem audytora.
