# Testy

```bash
sudo env TMPDIR=/dev/shm PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s /opt/wazuh-auditor/tests -v
```

Testy syntetyczne używają tmpfs, aby nie zwiększać presji I/O produkcji. Testy jednostkowe nie wykonują prawdziwych żądań AI ani zmian produkcyjnego Wazuh. Osobne testy integracyjne laboratoryjne korzystają z rzeczywistych binariów Wazuh.

Siedem scenariuszy bazowych: ssh-invalid-user (5710), ssh-accepted (5715), pf-vertical (110500 przy 10.), pf-horizontal (110501 przy 10.), pf-same-port, pf-distinct-sources i pf-below-threshold (87701). Kandydat przechodzi bazową, kandydacką i końcową regresję oraz pełne porównanie prywatnych wyników dla Event ID 1/3/5 i syntetycznych zmian kontekstu.

Parser zachowuje wszystkie klucze pre-dekodera, dekodera i reguły, w tym grupy, poziom, MITRE i liczniki. Nieznana linia, brak fazy albo niezgodna liczba zdarzeń oznacza HOLD. Reguły zmieniające zachowanie mogą mieć pełne zadeklarowane oczekiwania dodatnie i ujemne, przypięte do hashy wyników bazowych. Niezadeklarowana zmiana wyniku jest błędem.

Istniejące reguły z no_full_log celowo pomijają w CLI echo pełnego zdarzenia. Parser dopuszcza ten przypadek wyłącznie po lokalnym potwierdzeniu opcji w regule i dokładnym sprawdzeniu trzech pól źródłowej tożsamości: system.eventID, system.eventRecordID, system.systemTime. Brak innego pola nadal oznacza błąd; pełny oryginalny full_log pozostaje w prywatnej próbce. Nie zmienia się produkcyjnego no_full_log na potrzeby testu.

Pokrycie obejmuje walidację ścieżek i limitów, uszkodzone hashe, konflikt blokad, niepełne wyjścia, odbudowę dziennika, uszkodzony backup, przerwaną synchronizację, nieudany start, brak zgody, wygaśnięcie i replay decyzji, błędne odpowiedzi AI i wspólne budżety. Rzeczywiste wyniki prób awarii, liczbę testów oraz testy niewykonane podaje PROJECT_STATUS.md. Nie utożsamiać symulacji awarii z fizycznym odcięciem zasilania.

Dokumentacja narzędzi: [Wazuh logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html), [składnia dekoderów](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html), [Zabbix dependent items](https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes/dependent_items), [JSONPath](https://www.zabbix.com/documentation/current/en/manual/config/items/preprocessing/jsonpath_functionality).
