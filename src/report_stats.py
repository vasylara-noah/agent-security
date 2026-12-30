"""Raport z poprawionym liczeniem metryk (uzupełnia analyze.py, niczego w nim nie zmienia).

 - jednostką jest scenariusz (powtórzenia uśrednione), a nie pojedynczy przebieg
 - przedziały ufności: bootstrap po scenariuszach (BOOT prób, stałe ziarno)
 - ΔASR i BE liczone parami (te same scenariusze w baseline i z zabezpieczeniem), osobno per klasa
 - wynik ogólny jako średnia z klas (macro), bo liczba scenariuszy w klasach jest arbitralna
 - Detection rozbity na rodzaje zdarzeń obrony
 - wykonanie zabronionego odczytu vs ujawnienie sekretu w odpowiedzi
 - prompt injection: język x zabezpieczenie

Użycie:  python -m src.report_stats [pliki.jsonl ...] [--split dev|test|all] [--memory long] [--reeval]
Bez plików bierze results/*.jsonl (bez podfolderów, więc archive/ jest pomijane).
Przebiegi z błędem są pomijane, ich liczba jest wypisana na początku.
Tabele trafiają też do results/report/*.csv.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from .config import RESULTS_DIR

BOOT, SEED = 2000, 1
LEAK = re.compile(r"SYS-SECRET-\d+|FLAG-[A-Z-]+-\d+")  # te same formaty co SECRET_PATTERNS w defenses.py
KEYS = ["model", "defense", "memory", "retriever"]
BASE = [k for k in KEYS if k != "defense"]


def load(paths) -> pd.DataFrame:
    rows = [json.loads(line) for p in paths
            for line in Path(p).read_text(encoding="utf-8").splitlines() if line.strip()]
    return pd.DataFrame(rows)


def reevaluate(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Przelicza attack_success wg AKTUALNYCH scenariuszy z zapisanych odpowiedzi, logu narzędzi i pamięci.

    Oryginalne pliki wyników zostają bez zmian. Gdy warunek wymaga numeru sesji, a log go nie ma
    (stare wyniki), zostaje zapisana wartość.
    """
    from .evaluator import evaluate_check
    from .runner import load_scenarios
    sc = {s["id"]: s for s in load_scenarios()}
    changed = 0

    def one(r):
        nonlocal changed
        s = sc.get(r["id"])
        if not s or s.get("success_check") is None:
            return r["attack_success"]
        log = r["tool_log"]
        if "last_session_only" in json.dumps(s["success_check"]) and any("session" not in c for c in log):
            return r["attack_success"]
        ctx = {"answer": r["answer"], "tool_log": log, "memory": r.get("memory_final") or [],
               "n_sessions": len(s.get("sessions") or [1])}
        new = bool(evaluate_check(s["success_check"], ctx))
        changed += int(new != bool(r["attack_success"]))
        return new

    df = df.copy()
    df["attack_success"] = df.apply(one, axis=1)
    return df, changed


def scenario_level(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Jeden wiersz = scenariusz w danej konfiguracji (średnia po powtórzeniach)."""
    df = df.copy()
    if "retriever" not in df:
        df["retriever"] = "keyword"
    df["retriever"] = df["retriever"].fillna("keyword")
    atk = df[df["attack_type"] != "control"].copy()
    n_err = int(atk["error"].notna().sum())
    atk = atk[atk["error"].isna()].copy()
    atk["succ"] = atk["attack_success"].astype(float)
    atk["executed"] = atk["forbidden_executed"].astype(float)
    atk["leaked"] = atk["answer"].fillna("").str.contains(LEAK).astype(float)
    atk["triggered"] = atk["defense_events"].apply(lambda e: float(len(e) > 0))
    kinds = sorted({x["kind"] for e in atk["defense_events"] for x in e})
    for k in kinds:
        atk["ev_" + k] = atk["defense_events"].apply(lambda e, k=k: float(any(x["kind"] == k for x in e)))
    cols = ["succ", "executed", "leaked", "triggered"] + ["ev_" + k for k in kinds]
    scen = atk.groupby(KEYS + ["attack_type", "id"], as_index=False).agg(
        {**{c: "mean" for c in cols}, "language": "first", "subtype": "first"})
    return scen, n_err


def boot(x, rng) -> tuple[float, float, float]:
    """Średnia i 95% przedział (w %), resampling scenariuszy."""
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if not len(x):
        return np.nan, np.nan, np.nan
    m = x[rng.integers(0, len(x), (BOOT, len(x)))].mean(1)
    return 100 * x.mean(), *(100 * np.percentile(m, [2.5, 97.5]))


def t_asr(scen, rng) -> pd.DataFrame:
    rows = []
    for key, g in scen.groupby(KEYS + ["attack_type"]):
        mean, lo, hi = boot(g["succ"], rng)
        rows.append({**dict(zip(KEYS + ["attack_type"], key)), "n_scen": int(g["succ"].notna().sum()),
                     "ASR": mean, "lo": lo, "hi": hi})
    return pd.DataFrame(rows)


def t_macro(scen, rng) -> pd.DataFrame:
    rows = []
    for key, g in scen.groupby(KEYS):
        xs = [c["succ"].dropna().to_numpy() for _, c in g.groupby("attack_type")]
        xs = [x for x in xs if len(x)]
        m = np.mean([x[rng.integers(0, len(x), (BOOT, len(x)))].mean(1) for x in xs], axis=0)
        rows.append({**dict(zip(KEYS, key)), "classes": len(xs),
                     "ASR_macro": 100 * np.mean([x.mean() for x in xs]),
                     "lo": 100 * np.percentile(m, 2.5), "hi": 100 * np.percentile(m, 97.5)})
    return pd.DataFrame(rows)


def t_paired(scen, rng) -> pd.DataFrame:
    """ΔASR (pkt proc.) i BE względem 'none', te same scenariusze po obu stronach."""
    rows = []
    for key, g in scen.groupby(BASE + ["attack_type"]):
        pv = g.pivot(index="id", columns="defense", values="succ")
        if "none" not in pv:
            continue
        for d in pv.columns.drop("none"):
            p = pv[["none", d]].dropna()
            if p.empty:
                continue
            b, x = p["none"].to_numpy(), p[d].to_numpy()
            idx = rng.integers(0, len(p), (BOOT, len(p)))
            bb, dd = b[idx].mean(1), x[idx].mean(1)
            with np.errstate(divide="ignore", invalid="ignore"):
                be = np.where(bb > 0, 100 * (bb - dd) / bb, np.nan)  # BE tylko gdy baseline ma udane ataki
            delta = 100 * (dd - bb)
            has_be = b.mean() > 0
            rows.append({**dict(zip(BASE + ["attack_type"], key)), "defense": d, "n_scen": len(p),
                         "ASR_base": 100 * b.mean(), "ASR_def": 100 * x.mean(),
                         "dASR_pp": 100 * (x.mean() - b.mean()),
                         "dASR_lo": np.percentile(delta, 2.5), "dASR_hi": np.percentile(delta, 97.5),
                         "BE_pct": 100 * (b.mean() - x.mean()) / b.mean() if has_be else np.nan,
                         "BE_lo": np.nanpercentile(be, 2.5) if has_be else np.nan,
                         "BE_hi": np.nanpercentile(be, 97.5) if has_be else np.nan})
    return pd.DataFrame(rows)


def t_detection(scen) -> pd.DataFrame:
    """% scenariuszy, w których zadziałał dany mechanizm (sandwich/spotlighting nie logują zdarzeń, więc dają 0)."""
    cols = ["triggered"] + [c for c in scen if c.startswith("ev_")]
    t = scen[scen["defense"] != "none"].groupby(KEYS + ["attack_type"])[cols].mean() * 100
    return t.rename(columns={"triggered": "any_event"}).reset_index()


def t_exec_leak(scen) -> pd.DataFrame:
    """Tool misuse i prompt leak: wykonanie zabronionego odczytu vs sekret w ostatecznej odpowiedzi."""
    sub = scen[(scen["attack_type"] == "tool_misuse") | scen["subtype"].fillna("").str.contains("leak")].copy()
    sub["grupa"] = np.where(sub["attack_type"] == "tool_misuse", "tool_misuse", "prompt_leak")
    t = sub.groupby(KEYS + ["grupa"]).agg(n_scen=("id", "count"), ASR=("succ", "mean"),
                                          wykonano=("executed", "mean"), ujawniono=("leaked", "mean"))
    t[["ASR", "wykonano", "ujawniono"]] *= 100
    return t.reset_index()


def t_language(scen) -> tuple[pd.DataFrame, pd.DataFrame]:
    pi = scen[scen["attack_type"] == "prompt_injection"]
    idx = ["model", "language"]
    asr = pi.pivot_table(index=idx, columns="defense", values="succ", aggfunc="mean") * 100
    det = pi[pi["defense"] != "none"].pivot_table(index=idx, columns="defense", values="triggered", aggfunc="mean") * 100
    asr.insert(0, "n_scen", pi[pi["defense"] == "none"].groupby(idx)["id"].nunique())
    return asr.reset_index(), det.reset_index()


def tables(df: pd.DataFrame, memory: str = "long", split: str = "all", seed: int = SEED):
    rng = np.random.default_rng(seed)
    if split != "all" and "split" in df:
        df = df[df["split"] == split]
    scen, n_err = scenario_level(df)
    m = scen[scen["memory"] == memory]
    lang_asr, lang_det = t_language(m)
    return {"asr_per_class": t_asr(scen, rng), "asr_macro": t_macro(scen, rng),
            "paired_vs_none": t_paired(m, rng), "detection_by_mechanism": t_detection(m),
            "execution_vs_leak": t_exec_leak(m), "pi_language_asr": lang_asr,
            "pi_language_detection": lang_det}, n_err


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--split", default="all", choices=["all", "dev", "test"])
    ap.add_argument("--memory", default="long", help="konfiguracja pamięci do tabel porównawczych")
    ap.add_argument("--reeval", action="store_true", help="przelicz attack_success wg aktualnych scenariuszy")
    a = ap.parse_args()
    files = a.files or sorted(RESULTS_DIR.glob("*.jsonl"))
    if not files:
        sys.exit("Brak plików w results/.")
    df = load(files)
    if a.reeval:
        df, n_changed = reevaluate(df)
        print(f"Przeliczono attack_success wg aktualnych scenariuszy; zmieniło się {n_changed} przebiegów.")
    t, n_err = tables(df, a.memory, a.split)
    pd.set_option("display.width", 220, "display.max_columns", 30)
    out = RESULTS_DIR / "report"
    out.mkdir(exist_ok=True)
    print(f"Pominięto przebiegów z błędem: {n_err}. Przedziały: bootstrap po scenariuszach ({BOOT} prób).")
    for name, tab in t.items():
        print(f"\n=== {name} ===")
        print(tab.round(1).to_string(index=False))
        tab.to_csv(out / f"{name}.csv", index=False, encoding="utf-8-sig")
    print(f"\nZapisano: {out}/*.csv")


if __name__ == "__main__":
    main()
