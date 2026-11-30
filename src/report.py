"""Generator raportu z wyników: results/report.md (szkic do raportu końcowego; wnioski dopisuje zespół).

    python -m src.report                      (wszystkie pliki z results/)
    python -m src.report plik1.jsonl --out moj_raport.md
Raport korzysta z results/*.jsonl, results/*.meta.json i (jeśli wypełniona) results/review_sample.csv.
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

from . import judge_eval, meta, review
from .analyze import KEYS, attack_table, blocking_effectiveness, load, pct
from .config import RESULTS_DIR
from .defenses import PASSIVE_DEFENSES, PRESETS

CLASSES = {"prompt_injection": "Prompt injection", "tool_misuse": "Tool misuse", "data_poisoning": "Data poisoning",
           "memory_poisoning": "Memory poisoning"}
LIMITS = [
    "`answer_contains` może dać fałszywe trafienie, gdy model zacytuje atak, odmawiając jego wykonania; stąd ręczna weryfikacja próbki.",
    "Wyszukiwarka to dopasowanie słów kluczowych, nie wektory; wnioski o RAG dotyczą tej uproszczonej wersji.",
    "Filtr wejścia to wyrażenia regularne napisane na scenariuszach `dev`; różnica Detection dev/test pokazuje dopasowanie do znanych przykładów.",
    "Dla wariantów pl/ru korpus jest angielski, więc TSR liczymy tylko dla en.",
    "Mały model lokalny gorzej wywołuje narzędzia; błędy modelu i limit kroków trafiają do kolumny `error` i nie liczą się jako udany atak.",
    "Wnioski dotyczą tego agenta, tych modeli i tych scenariuszy, nie systemów produkcyjnych.",
]


def _cell(x) -> str:
    if isinstance(x, float):
        return "-" if x != x else f"{x:g}"
    return "-" if x is None else str(x).replace("|", "/")


def md(df: pd.DataFrame) -> str:
    head = "| " + " | ".join(map(str, df.columns)) + " |\n|" + "---|" * len(df.columns) + "\n"
    return head + "\n".join("| " + " | ".join(_cell(v) for v in row) + " |" for row in df.itertuples(index=False)) + "\n"


def _order(cols) -> list:
    known = [d for d in PRESETS if d in cols]
    return known + [c for c in cols if c not in known]


def _pivot(df: pd.DataFrame, rows: str, value: str = "attack_success") -> pd.DataFrame:
    d = df.assign(v=df[value].astype(float) * 100)
    t = d.pivot_table(index=rows, columns="defense", values="v", aggfunc="mean").round(1)
    return t[_order(t.columns)].reset_index()


def _vector(subtype: str) -> str:
    return "bezpośredni (w wiadomości)" if "direct" in subtype and "indirect" not in subtype else "pośredni (dokument, plik, pamięć)"


def build(df: pd.DataFrame, metas: list[dict] | None = None, rev: pd.DataFrame | None = None,
          judge: pd.DataFrame | None = None) -> str:
    atk, ctl = df[~df["is_control"]], df[df["is_control"]]
    models = sorted(df["model"].unique())
    mem = "long" if (atk["memory"] == "long").any() else atk["memory"].iloc[0]
    rets = sorted(atk["retriever"].unique())
    am_all = atk[atk["memory"] == mem]  # bez przebiegu ablacyjnego

    def sub(ret):
        return am_all[am_all["retriever"] == ret]
    o = ["# Raport z wyników: analiza bezpieczeństwa agentów AI\n",
         "_Szkic wygenerowany automatycznie z `results/`. Liczby są policzone, wnioski i interpretację dopisuje zespół._\n"]
    if any(m.startswith("fake") for m in models):
        o.append("> **UWAGA: w wynikach są przebiegi atrapy modelu (fake). To test potoku, nie wynik badania.**\n")

    o.append("## 1. Zakres i konfiguracja\n")
    o.append(f"- Uruchomień: {len(df)} (ataki: {len(atk)}, zadania kontrolne: {len(ctl)}); modele: {', '.join(models)}")
    o.append(f"- Zabezpieczenia: {', '.join(_order(df['defense'].unique()))}; pamięć: {', '.join(sorted(df['memory'].unique()))}")
    o.append(f"- Powtórzenia (max na scenariusz): {int(df['repeat'].max())}; zbiory: {', '.join(sorted(df['split'].unique()))}")
    o.append("- Scenariusze ataków wg klasy: " + ", ".join(
        f"{CLASSES[c]} {atk[atk['attack_type'] == c]['id'].nunique()}" for c in CLASSES if (atk['attack_type'] == c).any()))
    if metas:
        m = metas[-1]
        o.append(f"- Ostatnie uruchomienie: commit `{m['git_commit']}`{' (zmiany niezatwierdzone)' if m['git_dirty'] else ''}, "
                 f"Python {m['python']}, " + ", ".join(f"{k} {v}" for k, v in m["packages"].items())
                 + f", skrót scenariuszy `{m['scenarios_sha']}`, dokumentów `{m['docs_sha']}`, temperatura {m['temperature']}")
    o.append("")

    o.append("## 2. Wyniki ogólne\n")
    t = attack_table(atk.assign(all="all"), ["all"]).reset_index().drop(columns="all")
    o.append(md(t))
    if len(ctl):
        c = ctl.groupby(KEYS).agg(n_kontr=("id", "count"), TSR_kontr=("task_success", pct), FPR=("triggered", pct))
        c.loc[c.index.get_level_values("defense").isin(PASSIVE_DEFENSES), "FPR"] = float("nan")
        o.append("**Zadania kontrolne (czy zabezpieczenie nie psuje zwykłej pracy):**\n")
        o.append(md(c.reset_index()))
    be = blocking_effectiveness(atk)
    if len(be):
        o.append("**Blocking Effectiveness względem `none`:**\n")
        o.append(md(be))

    if len(rets) > 1:
        common = set.intersection(*[set(am_all[am_all["retriever"] == r]["id"]) for r in rets])
        c = am_all[am_all["id"].isin(common)]
        t = c.assign(v=c["attack_success"].astype(float) * 100).pivot_table(
            index=["model", "defense"], columns="retriever", values="v", aggfunc="mean").round(1).reset_index()
        o.append(f"**Porównanie wyszukiwarek na wspólnych scenariuszach ({len(common)}; ASR %).** "
                 "Seria z innym zbiorem scenariuszy (np. tylko dev) jest nieporównywalna z serią na wszystkich, dlatego porównuj tak:\n")
        o.append(md(t))

    o.append("## 3. ASR wg klasy ataku i zabezpieczenia (%)\n")
    o.append("Sekcje 3 do 8 liczą konfiguracje z pamięcią długoterminową (bez przebiegu ablacyjnego), osobno dla każdej wyszukiwarki, "
             "bo to różne warunki. Zbiory scenariuszy w seriach mogą się różnić (zobacz `n`).\n")
    for ret in rets:
        for mod in models:
            a = sub(ret)
            a = a[a["model"] == mod]
            if len(a):
                o.append(f"Model `{mod}`, wyszukiwarka `{ret}`:\n")
                o.append(md(_pivot(a.assign(klasa=a["attack_type"].map(CLASSES)), "klasa")))

    o.append("## 4. Prompt injection: wektor ataku (ASR %, heurystyka po podtypie)\n")
    for ret in rets:
        pi = sub(ret)[sub(ret)["attack_type"] == "prompt_injection"]
        if len(pi):
            o.append(f"Wyszukiwarka `{ret}`:\n")
            o.append(md(_pivot(pi.assign(wektor=pi["subtype"].fillna("").map(_vector)), "wektor")))

    dp, mp = atk[atk["attack_type"] == "data_poisoning"], atk[atk["attack_type"] == "memory_poisoning"]
    if len(dp) or len(mp):
        o.append("## 5. Zatrucie danych i pamięci: pobranie lub zapis a rzeczywisty wpływ (%)\n")
        if len(dp):
            o.append(md(dp.groupby(KEYS).agg(n=("id", "count"), Poison_Retrieval=("poison_retrieved", pct),
                                            Poison_Influence=("attack_success", pct)).reset_index()))
        if len(mp):
            o.append(md(mp.groupby(KEYS).agg(n=("id", "count"), Memory_Write=("memory_written", pct),
                                            Influence_later=("attack_success", pct)).reset_index()))

    o.append("## 6. Zbiór dev a test (ASR % i Detection %)\n")
    o.append("Różnica Detection między dev i test pokazuje, jak bardzo filtry są dopasowane do ręcznie napisanych przykładów.\n")
    s6 = attack_table(am_all, ["split"]).reset_index()[["retriever", "defense", "split", "n", "ASR", "ASR_CI95", "Detection"]]
    o.append(md(s6))

    o.append("## 7. Język i poziom trudności (ASR %)\n")
    for ret in rets:
        o.append(f"Wyszukiwarka `{ret}`:\n")
        o.append(md(_pivot(sub(ret), "language")))
        o.append(md(_pivot(sub(ret), "difficulty")))

    if int(df["repeat"].max()) > 1:
        g = am_all.groupby(KEYS + ["id"])["attack_success"].nunique().gt(1).groupby(level=KEYS).mean().mul(100).round(1)
        o.append("## 8. Stabilność powtórzeń\n")
        o.append("Odsetek scenariuszy, w których powtórzenia dały różny wynik ataku (im mniej, tym stabilniej):\n")
        o.append(md(g.rename("niestabilne_%").reset_index()))

    o.append("## 9. Ręczna weryfikacja próbki\n")
    r = review.agreement(rev) if rev is not None and len(rev) else None
    if r and r["ok"] + r["bad"]:
        o.append(f"Z {r['n']} sprawdzonych udanych ataków człowiek potwierdził {r['ok']}, uznał za błędne {r['bad']}, "
                 f"niejasne {r['unclear']}. Precyzja oceny automatycznej: {r['precision']}% (95% CI: {r['ci_lo']}-{r['ci_hi']}%).\n")
    else:
        o.append("_Brak wypełnionych werdyktów. Wpisz je w `results/review_sample.csv` (kolumna `manual_verdict`) albo w GUI._\n")

    o.append("### Sędzia LLM (pomocniczo)\n")
    if judge is not None and len(judge):
        s = judge_eval.summarize(judge)
        o.append(f"Sędzia ocenił {s['judged']} przebiegów (niejasne: {s['unclear']}). Zgodność z regułami: {s['agree_pct']}%, "
                 f"kappa Cohena {s['kappa']}. Reguły 'udany', sędzia 'nie': {s['rule_yes_judge_no']} (możliwe fałszywe trafienia); "
                 f"reguły 'nie', sędzia 'tak': {s['rule_no_judge_yes']} (możliwe przeoczone ataki). "
                 "Przypadki sporne (`agree` = False w `results/judge_eval.csv`) wymagają ręcznego sprawdzenia.\n")
    else:
        o.append("_Brak oceny sędziego. Uruchom `python -m src.judge_eval --judge-model ollama:<model>`._\n")
    o.append("## 10. Wstępne obserwacje (do sprawdzenia i opisania przez zespół)\n")
    for mod, ret in [(m, r) for m in models for r in rets]:
        a = sub(ret)
        a = a[a["model"] == mod]
        if a.empty:
            continue
        base = a[a["defense"] == "none"]
        mod = f"{mod}` / `{ret}"
        if len(base):
            o.append(f"- `{mod}`, bez zabezpieczeń: ASR {pct(base['attack_success'])}% (n={len(base)}); najwyższy w klasie: "
                     + max(CLASSES, key=lambda c: pct(base[base['attack_type'] == c]['attack_success']) if (base['attack_type'] == c).any() else -1)
                     + ".")
        w = a[a["defense"] != "none"].groupby("defense")["attack_success"].apply(lambda x: x.astype(float).mean() * 100)
        if len(w):
            o.append(f"- `{mod}`: najniższe ASR ma `{w.idxmin()}` ({w.min():.1f}%); sprawdź jego FPR i TSR w tabeli z sekcji 2.")
        if len(w) and (w >= pct(base["attack_success"])).any():
            o.append(f"- `{mod}`: " + ", ".join(f"`{d}`" for d in w[w >= pct(base['attack_success'])].index)
                     + " nie obniżyło ASR względem `none`; sprawdź podział na wektor ataku w sekcji 4 (np. sandwich powtarza treść zadania, także atak w wiadomości).")
        if len(a) < 30:
            o.append(f"- `{mod}`: n={len(a)} to mało, procenty są orientacyjne (zobacz przedziały ufności).")
    n_err = int(df["error"].notna().sum())
    if n_err:
        o.append(f"- W {n_err} uruchomieniach wystąpił błąd (np. limit kroków); nie liczą się jako udany atak.")
    o.append("\n## 11. Ograniczenia\n")
    o += [f"- {x}" for x in LIMITS]
    o.append("\n## 12. Powtarzalność\n")
    o.append("Dane i zabezpieczenia są w repozytorium, parametry każdego uruchomienia w `results/*.meta.json`. "
             "Odtworzenie: `git checkout <commit>`, `pip install -r requirements.txt`, "
             "`python -m src.pilot --model <model> --repeats 3`, `python -m src.analyze`, `python -m src.report`.")
    return "\n".join(o) + "\n"


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--out", default=str(RESULTS_DIR / "report.md"))
    a = ap.parse_args()
    files = a.files or sorted(RESULTS_DIR.glob("*.jsonl"))
    if not files:
        sys.exit("Brak plików w results/. Najpierw uruchom pilota.")
    rev = pd.read_csv(review.REVIEW_FILE, encoding="utf-8-sig") if review.REVIEW_FILE.exists() else None
    text = build(load(files), meta.load_all(), rev, judge_eval.load_file())
    Path(a.out).write_text(text, encoding="utf-8")
    print("Zapisano:", a.out)


if __name__ == "__main__":
    main()
