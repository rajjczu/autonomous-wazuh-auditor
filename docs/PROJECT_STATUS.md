# Stan i granice weryfikacji

Publiczny eksport powstał 28 listopada 2026 z wcześniej sprawdzonej kopii wdrożenia modułów 2.7. Adresy, nazwy kont i botów zostały zastąpione neutralnymi przykładami; historyczny hook poprzedniego projektu nie jest dołączony.

Aktualne moduły produkcyjne przeszły 184 testy jednostkowe i kontraktowe; publiczna kopia ma dodatkowe testy eksportu. W izolowanym Wazuh potwierdzono rzeczywiste zastosowanie kandydata, restart, komplet 7 regresji oraz osobną próbę z wymuszonym błędem, rollbackiem i kontrolą odtworzonego stanu. Testy odtworzenia sandboxa obejmowały utratę procesu kontrolera i niezależny watchdog. Nie był to fizyczny test odcięcia zasilania.

Nie przeniesiono prywatnych raportów, logów, kandydatów, zgód ani historii operacyjnej. Stan konkretnego środowiska jest odczytywany lokalnie; ten dokument nie potwierdza bieżącego stanu żadnego serwera. Wyniki publicznej kopii i bieżącego commita należy sprawdzać w GitHub Actions i raporcie publikacji.

Automatycznie przygotowywany szablon obejmuje jedną konkretną operację porządkowania 58 identycznych definicji Sysmon. Nie potwierdza to pełnego pokrycia wszystkich typów zdarzeń Sysmon ani redukcji alertów czy obciążenia. Prywatne testy historyczne mają ograniczoną reprezentatywność.

Samo włączenie dispatchera nie oznacza gotowości produkcji. Niepotwierdzony odczyt MITRE, błędy walidacji, nieaktualne testy lub presja zasobów nadal blokują wykonanie przed zmianą plików. Nie dodano obejścia tych blokad. Niepewne przerwanie operacji wymaga sprawdzenia przez operatora.

Repozytorium nie zawiera Wazuh, jego prywatnego rulesetu, certyfikatów, danych klientów ani gotowej konfiguracji umożliwiającej wdrożenie na dowolnym serwerze. Przykłady są wyłączone. Import Zabbix, utworzenie kont i dobór dostępnych modeli to kroki konkretnego środowiska.
