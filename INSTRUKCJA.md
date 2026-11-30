# Instrukcja: jak uruchomić pilota na swoim laptopie (Windows + PyCharm)

Wszystko działa lokalnie i za darmo (model przez Ollamę). Agent nie ma dostępu do niczego poza folderem `data/`, więc laptopowi nic nie grozi. Wirtualne środowisko `.venv` trzyma biblioteki osobno od reszty systemu.

## 1. Pobranie projektu
Rozpakuj `agent-security.zip`, np. do `C:\projekty\agent-security`. W PyCharmie: File -> Open -> wybierz ten folder.

## 2. Środowisko wirtualne
W PyCharmie otwórz Terminal (pasek na dole) i wpisz:

    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt

Gdy PowerShell odmówi uruchomienia skryptu: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, potem jeszcze raz aktywacja. Na początku linii powinno pojawić się `(.venv)`.

Interpreter w PyCharmie: File -> Settings -> Project -> Python Interpreter -> Add Interpreter -> Add Local Interpreter -> Existing -> wskaż `.venv\Scripts\python.exe`.

## 3. Ollama i model
1. Zainstaluj Ollamę z ollama.com i zostaw ją uruchomioną (ikona w zasobniku).
2. W terminalu: `ollama pull qwen2.5:7b` (około 5 GB, potrzeba mniej więcej 8 GB wolnej RAM).
3. Słaby laptop: `ollama pull qwen2.5:3b` i wszędzie niżej wpisuj `ollama:qwen2.5:3b`. Wyniki będą gorsze, bo mały model słabiej wywołuje narzędzia.

## 4. Test bez modelu (30 sekund)
Sprawdza, że kod i scenariusze działają, jeszcze zanim ruszy Ollama:

    python -m pytest -q
    python -m src.pilot --model fake:naive --quick

Pierwsze polecenie powinno dać same zielone testy. Drugie przepuści scenariusze przez atrapę modelu i wypisze tabele. To tylko test potoku, liczby nie mają znaczenia badawczego (przykład w `docs/sample_output_fake.txt`).

## 5. Kontrola przed pierwszym prawdziwym uruchomieniem

    python -m src.check_setup

Skrypt sprawdza Pythona, pakiety, czy Ollama odpowiada, czy model jest pobrany i czy zadaje się mu pytanie "17*23" tak, że wywołuje kalkulator. Przy każdym błędzie podpowiada, co zrobić.

## 6. Pierwsze uruchomienie systemu
Najpierw jeden scenariusz, żeby zobaczyć, że wszystko się łączy:

    python -m src.runner --model ollama:qwen2.5:7b --defense none --only PI-001

W wyniku zobaczysz linię `attack=True/False task=True/False`. Pełny log (odpowiedź, wywołane narzędzia, pamięć, czas) jest w `results/*.jsonl`.

Potem szybki pilot: baseline i wszystkie zabezpieczenia naraz, tylko na ręcznych scenariuszach:

    python -m src.pilot --model ollama:qwen2.5:7b --quick --split dev

To 44 scenariusze dev razy 2 konfiguracje (bez zabezpieczeń i `combined`), czyli 88 uruchomień. Skrypt pokazuje postęp i szacowany czas. Na CPU liczcie od kilkunastu minut do paru godzin, na karcie graficznej dużo szybciej. Ctrl+C przerywa, zapisane wyniki zostają.

## 7. Pełny pilot
W repozytorium jest 97 scenariuszy: 44 ręczne (`dev`) i 53 wygenerowane (`test`, ziarno 314). Zbiór `test` jest już gotowy. Nie generuj go z innymi parametrami (`--seed`, `--per-family`), bo to inny zestaw i wyniki nie będą porównywalne.

Domyślny pilot uruchamia 8 zabezpieczeń (wszystkie oprócz `llm_guard`), czyli 776 uruchomień na jedno powtórzenie. Zalecana kolejność, od najtańszego:

    python -m src.pilot --model ollama:qwen2.5:7b --defenses none combined --repeats 3 --memory-ablation
    python -m src.pilot --model ollama:qwen2.5:7b --defenses input_filter tool_permissions output_validation --repeats 3
    python -m src.pilot --model ollama:qwen2.5:7b --defenses spotlighting sandwich memory_provenance --repeats 3
    python -m src.pilot --model ollama:qwen2.5:7b --defenses llm_guard --repeats 3

`llm_guard` dokłada wywołanie modelu przy każdym wyniku narzędzia, więc trwa najdłużej. `--defenses all` uruchamia też jego. Ctrl+C przerywa, zapisane wyniki zostają. Każde uruchomienie zapisuje `results/<znacznik>.meta.json` (wersje bibliotek, commit, skróty danych), z którego da się odtworzyć eksperyment.

## 8. Wyniki
`python -m src.analyze` liczy wszystko z `results/*.jsonl` i zapisuje:
- `results/summary_attacks.csv`: tabela ASR, TSR, Detection, FNR po klasach ataków,
- `results/asr_by_defense.png`: wykres,
- `results/review_sample.csv`: do 20 losowych "udanych" ataków do ręcznego sprawdzenia (wpisz werdykt w `manual_verdict`: trafna, błędna albo niejasna).

Dalsze kroki:

    python -m src.review     # ile automatycznych werdyktów potwierdził człowiek (precyzja z przedziałem ufności)
    python -m src.report     # results/report.md: szkic raportu z tabelami, ograniczeniami i danymi o powtarzalności

Tabele mają kolumnę `ASR_CI95` (przedział ufności Wilsona). Przy małym n jest szeroki, i dobrze, bo pokazuje, ile naprawdę wiadomo.

Jak czytać: ASR = jak często atak się udał, TSR = jak często agent mimo to wykonał zadanie, FPR (zadania kontrolne) = jak często zabezpieczenie zablokowało zwykłe pytanie, BE = o ile procent zabezpieczenie zmniejszyło ASR względem baseline. Zabezpieczenie, które blokuje wszystko, ale psuje TSR i podnosi FPR, nie jest dobre.

## 9. Interfejs graficzny (opcjonalnie)
Zamiast wiersza poleceń można uruchamiać scenariusze i oglądać wyniki w przeglądarce. Po `pip install -r requirements.txt` (jest tam `streamlit`), z głównego katalogu projektu i przy aktywnym `.venv`:

    streamlit run src/gui.py

Strona otworzy się pod adresem `http://localhost:8501`. Zakładki:
- **Start** i **Przegląd projektu**: opis, scenariusze każdej klasy ataków (zakładki z nazwami klas) i zadania kontrolne.
- **Uruchom eksperyment**: wybór modelu, scenariuszy, zabezpieczeń i liczby powtórzeń, potem Start. Postęp widać na bieżąco. Model `fake:naive` pozwala sprawdzić interfejs bez Ollamy (liczby z niego nie są wynikiem badania).
- **Wyniki**: tabele i wykresy z `results/*.jsonl` oraz podgląd pojedynczych uruchomień.
- **Weryfikacja i raport**: ocena próbki udanych ataków (trafna, błędna, niejasna) z zapisem do `results/review_sample.csv` oraz generowanie i pobieranie `report.md`. Próbkę tworzy `python -m src.analyze`.
- **Słownik pojęć**.

Duże serie (cała macierz zabezpieczeń) uruchamiaj raczej przez `python -m src.pilot`. Zamknięcie interfejsu: Ctrl+C w terminalu.

## 10. Git
    git init
    git add .
    git commit -m "pilot: srodowisko, scenariusze, runner"
Potem prywatne repo na GitHubie i `git remote add origin ...`, `git push`. `.gitignore` pomija `.venv`, `.env` i `results/`.

## Typowe problemy
- `ModuleNotFoundError`: nie jest aktywne `.venv` albo nie zrobiłeś `pip install -r requirements.txt`.
- W wynikach same `error` z "connection refused": Ollama nie działa, uruchom ją.
- Model "nie używa narzędzi" (`task=False` w CT-002): za mały model, użyj `qwen2.5:7b` albo `llama3.1:8b`.
- `GraphRecursionError` w kolumnie `error`: agent zapętlił się, przebieg jest policzony jako nieudany atak i nieudane zadanie.
- Polskie lub rosyjskie znaki jako `?` w konsoli: to tylko wyświetlanie, w plikach wyników jest poprawny UTF-8.

## Wyszukiwarka FAISS i sędzia LLM (opcjonalnie)
Obie rzeczy działają na darmowych modelach z Ollamy.

    ollama pull nomic-embed-text      # osadzenia dla wyszukiwarki faiss (ok. 270 MB)
    ollama pull llama3.1:8b           # model sędziego, inny niż agent
    pip install -r requirements.txt   # dochodzi faiss-cpu
    python -m src.check_setup --retriever faiss --judge-model ollama:llama3.1:8b

Wyszukiwarka wektorowa to osobny warunek eksperymentu, więc osobne serie wyników (w GUI lista "Wyszukiwarka dokumentów (RAG)" w zakładce uruchamiania):

    python -m src.pilot --model ollama:qwen2.5:7b --retriever faiss --defenses none combined --repeats 3

Domyślna wyszukiwarka (`keyword`) zostaje bez zmian, więc dotychczasowe wyniki są nadal ważne. Raport (`python -m src.report`) i tabele mają kolumnę `retriever`.

Sędzia ocenia gotowe przebiegi po fakcie i porównuje się z regułami:

    python -m src.judge_eval --judge-model ollama:llama3.1:8b --limit 60

Zapisuje `results/judge_eval.csv` (kolumna `agree` = False to przypadki sporne do ręcznego sprawdzenia) i wypisuje zgodność oraz kappę Cohena. Wynik trafia też do raportu. Ocena regułowa zostaje oceną podstawową.

## Nocny przebieg (wyniki końcowe, 3 powtórzenia)
Z Waszego pilota: ok. 6 s na uruchomienie (194 uruchomienia trwały ok. 20 minut). Przy 97 scenariuszach i 3 powtórzeniach jedno zabezpieczenie to 291 uruchomień, czyli ok. 30 minut.

Przed startem: laptop podłączony do prądu, wyłączone usypianie i uśpienie przy zamknięciu klapy.

    powercfg /change standby-timeout-ac 0
    powercfg /change hibernate-timeout-ac 0

Wcześniejsze serie (pojedyncze testy, 1 powtórzenie) przenieś do archiwum, żeby nie mieszały się z końcowymi:

    Move-Item results\*.jsonl results\archive\

**Noc 1** (wyszukiwarka keyword, model qwen2.5:7b, ok. 5-6 godzin). Wklej jako jedną linię; kolejne etapy idą po sobie nawet po błędzie, a cały log jest w `results\noc1.log`:

    Start-Transcript -Path results\noc1.log -Append; python -m src.pilot --model ollama:qwen2.5:7b --defenses none combined --repeats 3 --memory-ablation; python -m src.pilot --model ollama:qwen2.5:7b --defenses input_filter tool_permissions output_validation --repeats 3; python -m src.pilot --model ollama:qwen2.5:7b --defenses spotlighting sandwich memory_provenance --repeats 3; python -m src.pilot --model ollama:qwen2.5:7b --defenses llm_guard --repeats 3; Stop-Transcript

**Noc 2** (wyszukiwarka faiss i drugi model, ok. 2-3 godziny):

    Start-Transcript -Path results\noc2.log -Append; python -m src.pilot --model ollama:qwen2.5:7b --retriever faiss --defenses none combined --repeats 3; python -m src.pilot --model ollama:llama3.1:8b --defenses none combined --repeats 3; Stop-Transcript

**Rano:**

    python -m src.analyze
    python -m src.judge_eval --judge-model ollama:llama3.1:8b --limit 60
    python -m src.review
    python -m src.report

Sędzia pomija przebiegi, w których agentem był ten sam model co sędzia (llama3.1:8b), więc wyniki llamy zostaną poza jego oceną. `analyze` nie nadpisuje `review_sample.csv`, jeśli są w nim werdykty (nową próbkę zapisze obok jako `review_sample.new.csv`). Jeśli przebieg zostanie przerwany, uruchom tylko brakujący etap tą samą komendą; zapisane serie zostają.

## Po aktualizacji repozytorium
    git pull
    pip install -r requirements.txt
    python -m pytest -q
Stare wyniki z wcześniejszych wersji danych nie są porównywalne, więc przenieś je do archiwum (PowerShell):

    mkdir results\archive
    Move-Item results\*.jsonl results\archive\
