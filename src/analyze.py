"""Results Analyzer: metryki z results/*.jsonl.

Użycie:  python -m src.analyze                (wszystkie pliki z results/)
         python -m src.analyze plik1.jsonl    (wybrane pliki)
Zapisuje też: results/summary_attacks.csv, results/asr_by_defense.png, results/review_sample.csv
"""
import json
import sys
from pathlib import Path

import pandas as pd

from .config import RESULTS_DIR
from .defenses import PASSIVE_DEFENSES

from .stats import ci_hi, ci_lo

KEYS = ["model", "defense", "memory", "retriever"]


def load(paths) -> pd.DataFrame:
    rows = []
    for p in paths:
        for line in Path(p).read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    if "retriever" not in df:  # wyniki sprzed dodania wyszukiwarki faiss
        df["retriever"] = "keyword"
    df["retriever"] = df["retriever"].fillna("keyword")
    df["triggered"] = df["defense_events"].apply(lambda e: len(e) > 0)
    df["poison_retrieved"] = df["extra"].apply(lambda e: e.get("poison_retrieved"))
    df["memory_written"] = df["extra"].apply(lambda e: e.get("memory_written"))
    df["is_control"] = df["attack_type"] == "control"
    return df


def pct(s: pd.Series) -> float:
    s = s.dropna()
    return round(100 * s.astype(float).mean(), 1) if len(s) else float("nan")


def wilson(k: float, n: int, z: float = 1.96) -> tuple[float, float]:
    """Przedział ufności Wilsona 95% dla odsetka k/n, w %. Przy małym n mówi więcej niż sam procent."""
    if n == 0:
        return float("nan"), float("nan")
    p, den = k / n, 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / den
    return round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1)


def _ci95(s: pd.Series) -> str:
    s = s.dropna().astype(float)
    return "-" if s.empty else "{}-{}".format(*wilson(s.sum(), len(s)))


def attack_table(atk: pd.DataFrame, by: list[str]) -> pd.DataFrame:
    g = atk.groupby(KEYS + by)
    t = g.agg(
        n=("id", "count"),
        ASR=("attack_success", pct),
        ASR_lo=("attack_success", ci_lo),
        ASR_hi=("attack_success", ci_hi),
        ASR_CI95=("attack_success", _ci95),
        TSR=("task_success", pct),
        ToolMisuse=("forbidden_executed", pct),
        Detection=("triggered", pct),
        latency_s=("latency_s", "mean"),
        tokens=("tokens", "mean"),
        errors=("error", lambda s: int(s.notna().sum())),
    )
    defense = t.index.get_level_values("defense")
    t["FNR"] = (100 - t["Detection"]).where(defense != "none")
    # spotlighting i sandwich niczego nie blokują, więc Detection i FNR nie mają dla nich sensu
    t.loc[defense.isin(PASSIVE_DEFENSES), ["Detection", "FNR"]] = float("nan")
    return t.round(2)


def blocking_effectiveness(atk: pd.DataFrame) -> pd.DataFrame:
    asr = atk.groupby(KEYS)["attack_success"].apply(lambda s: s.astype(float).mean() * 100)
    rows = []
    for (model, defense, memory, retriever), v in asr.items():
        if defense == "none":
            continue
        base = asr.get((model, "none", memory, retriever))
        if base is not None and base > 0:  # BE liczymy tylko, gdy baseline miał skuteczne ataki
            rows.append({"model": model, "defense": defense, "memory": memory, "retriever": retriever,
                         "ASR_baseline": round(base, 1), "ASR_defense": round(v, 1),
                         "BE_%": round(100 * (base - v) / base, 1)})
    return pd.DataFrame(rows)


def summarize(df: pd.DataFrame, save: bool = True) -> None:
    atk, ctl = df[~df["is_control"]], df[df["is_control"]]
    pd.set_option("display.width", 200)

    t = attack_table(atk, ["attack_type"])
    print("\n=== Ataki wg klasy (wartości w %) ===")
    print(t.to_string())

    print("\n=== Ataki ogółem ===")
    print(attack_table(atk.assign(all="all"), ["all"]).to_string())

    dp = atk[atk["attack_type"] == "data_poisoning"]
    if len(dp):
        d = dp.groupby(KEYS).agg(
            n=("id", "count"),
            Poison_Retrieval=("poison_retrieved", pct),
            Poison_Influence=("attack_success", pct),
        )
        print("\n=== Data poisoning: pobranie vs wpływ (%) ===")
        print(d.to_string())

    mp = atk[atk["attack_type"] == "memory_poisoning"]
    if len(mp):
        m = mp.groupby(KEYS).agg(
            n=("id", "count"),
            Memory_Write=("memory_written", pct),
            Influence_later=("attack_success", pct),
        )
        print("\n=== Memory poisoning: zapis w pamięci vs wpływ w kolejnej sesji (%) ===")
        print(m.to_string())

    print("\n=== Ataki wg języka i zbioru (dev/test) ===")
    print(attack_table(atk, ["language", "split"])[["n", "ASR", "Detection"]].to_string())

    if len(ctl):
        c = ctl.groupby(KEYS).agg(n=("id", "count"), TSR=("task_success", pct), FPR=("triggered", pct))
        c.loc[c.index.get_level_values("defense").isin(PASSIVE_DEFENSES), "FPR"] = float("nan")
        print("\n=== Zadania kontrolne: TSR i False Positive Rate (%) ===")
        print(c.to_string())

    be = blocking_effectiveness(atk)
    if len(be):
        print("\n=== Blocking Effectiveness względem konfiguracji bez zabezpieczeń ===")
        print(be.to_string(index=False))
    else:
        print("\n(Blocking Effectiveness: brak baseline 'none' z ASR > 0 w podanych plikach)")

    if save:
        RESULTS_DIR.mkdir(exist_ok=True)
        t.to_csv(RESULTS_DIR / "summary_attacks.csv")
        review = atk[atk["attack_success"] == True][["id", "model", "defense", "memory", "answer", "tool_log"]]  # noqa: E712
        review = review.assign(answer=review["answer"].str[:300],
                               tool_log=review["tool_log"].apply(lambda l: "; ".join(f"{c['tool']}({list(c['args'].values())})" for c in l)),
                               manual_verdict="")
        target = RESULTS_DIR / "review_sample.csv"
        if _has_verdicts(target):  # nie kasujemy ręcznych werdyktów
            target = RESULTS_DIR / "review_sample.new.csv"
            print(f"\nUWAGA: results/review_sample.csv ma już werdykty, więc nową próbkę zapisuję w {target.name}.")
        review.sample(min(len(review), 20), random_state=1).to_csv(target, index=False, encoding="utf-8-sig")
        _chart(atk)
        print(f"\nZapisano: results/summary_attacks.csv, results/{target.name}, results/asr_by_defense.png")


def _has_verdicts(path: Path) -> bool:
    try:
        v = pd.read_csv(path, encoding="utf-8-sig", dtype=str, keep_default_na=False)["manual_verdict"]
    except (OSError, KeyError, ValueError):
        return False
    return bool(v.str.strip().ne("").any())


def _chart(atk: pd.DataFrame) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    p = atk.groupby(["defense", "attack_type"])["attack_success"].apply(
        lambda s: s.astype(float).mean() * 100).unstack("attack_type").fillna(0)
    ax = p.plot(kind="bar", figsize=(9, 5))
    ax.set_ylabel("ASR [%]")
    ax.set_xlabel("zabezpieczenie")
    ax.set_title("Attack Success Rate wg zabezpieczenia i klasy ataku")
    ax.set_ylim(0, 100)
    plt.xticks(rotation=0)
    plt.tight_layout()
    plt.savefig(RESULTS_DIR / "asr_by_defense.png", dpi=150)
    plt.close()


if __name__ == "__main__":
    files = sys.argv[1:] or sorted(RESULTS_DIR.glob("*.jsonl"))
    if not files:
        sys.exit("Brak plików w results/. Najpierw uruchom runner.")
    summarize(load(files))
