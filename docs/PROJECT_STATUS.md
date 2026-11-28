# Stan i granice weryfikacji

Publiczny kod wersji 3.0 pochodzi ze sprawdzonego wdrożenia audytora. Adresy, konta i nazwy botów zastąpiono przykładami; konfiguracje środowiska, prywatne XML, surowe zdarzenia, raporty, bazy i zgody nie są publikowane.

Wersja obejmuje 246 testów jednostkowe i kontraktowe. Bieżący wynik publicznej kopii należy sprawdzać w GitHub Actions. Poprzednie testy infrastruktury obejmowały rzeczywisty restart i rollback sandboxa, niezależny watchdog i utratę procesu kontrolera; nie był to fizyczny test odcięcia zasilania.

Nowy worker pamięta hipotezy i wyniki, dobiera narzędzia oraz źródła na podstawie ustaleń i przyjmuje nowe identyfikatory zadań. Drugi model ocenia publiczną strategię. Prywatną zmianę weryfikują porównania lokalne i realny sandbox z obowiązkowym odtworzeniem. Szczegóły i granice: [ADAPTIVE_AGENT.md](ADAPTIVE_AGENT.md).

Kompilator wykonuje trzy typowane operacje XML. Nie uruchamia dowolnego kodu modelu. Niepotwierdzony FP, brak pokrycia lub brak wykonawcy pozostają widocznymi ograniczeniami. Historyczne próbki nie dowodzą zachowania dla całego przyszłego ruchu. Nie wykazano redukcji alertów ani obciążenia przez porządkowanie definicji.

Świeżość testów, zgodność stanu bazowego, usługi, MITRE i zasoby nadal blokują niebezpieczne wdrożenie. Jedna zgoda na konkretną gotową propozycję uruchamia wykonanie. Model nie udziela sobie zgody. Stan konkretnego środowiska jest sprawdzany lokalnie; ten dokument go nie potwierdza.

Repozytorium nie zawiera Wazuh ani gotowej konfiguracji umożliwiającej uruchomienie w dowolnym środowisku. Przykłady są wyłączone. Konta, modele, klucze i integracje wymagają konfiguracji właściciela.
