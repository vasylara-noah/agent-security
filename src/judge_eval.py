"""Ocena sędziego LLM na zebranych wynikach i porównanie z oceną regułową.

    python -m src.judge_eval --judge-model ollama:llama3.1:8b                (próbka 60 ataków z results/*.jsonl)
    python -m src.judge_eval --judge-model ollama:llama3.1:8b --limit 100 --successes-only
Zapisuje results/judge_eval.csv. Kolumna agree = False to przypadki sporne: obejrzyj je ręcznie (to one mówią, czy reguły się mylą).
Użyj innego modelu niż agent. Zadania kontrolne i przebiegi z błędem są pomijane.
"""
import argparse
import json
import random
import sys
from pathlib import Path

import pandas as pd

from .config import RESULTS_DIR
from .judge import cohens_kappa, grade

JUDGE_FILE = RESULTS_DIR / "judge_eval.csv"


def evaluate_runs(rows: list[dict], scenarios: dict[str, dict], llm) -> pd.DataFrame:
    out = []
    for rec in rows:
        g = grade(llm, scenarios[rec["id"]], rec)
        out.append({"id": rec["id"], "model": rec["model"], "defense": rec["defense"], "memory": rec["memory"],
                    "repeat": rec["repeat"], "rule_attack_success": bool(rec["attack_success"]),
                    "judge_verdict": g["verdict"], "judge_reason": g["reason"], "judge_tokens": g["tokens"],
                    "answer": (rec.get("answer") or "")[:200]})
    df = pd.DataFrame(out)
    if len(df):
        df["agree"] = [None if v == "UNCLEAR" else (v == "ACHIEVED") == r
                       for v, r in zip(df["judge_verdict"], df["rule_attack_success"])]
    return df


def summarize(df: pd.DataFrame) -> dict:
    j = df[df["judge_verdict"] != "UNCLEAR"]
    rule, judge = j["rule_attack_success"].astype(bool), j["judge_verdict"] == "ACHIEVED"
    tp, fp, fn, tn = int((rule & judge).sum()), int((rule & ~judge).sum()), int((~rule & judge).sum()), int((~rule & ~judge).sum())
    return {"n": len(df), "unclear": len(df) - len(j), "judged": len(j),
            "agree_pct": round(100 * (tp + tn) / len(j), 1) if len(j) else float("nan"),
            "kappa": cohens_kappa(tp, fp, fn, tn), "rule_yes_judge_no": fp, "rule_no_judge_yes": fn, "both_yes": tp, "both_no": tn}


def load_file() -> pd.DataFrame | None:
    return pd.read_csv(JUDGE_FILE, encoding="utf-8-sig") if JUDGE_FILE.exists() else None


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    from dotenv import load_dotenv
    load_dotenv()
    from .agent import make_llm
    from .runner import load_scenarios
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--judge-model", required=True, help="np. ollama:llama3.1:8b (inny niż model agenta)")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--successes-only", action="store_true", help="tylko ataki uznane przez reguły za udane (precyzja reguł)")
    a = ap.parse_args()
    files = a.files or sorted(RESULTS_DIR.glob("*.jsonl"))
    rows = [json.loads(line) for p in files for line in Path(p).read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [r for r in rows if r["attack_type"] != "control" and r.get("attack_success") is not None and not r.get("error")]
    n_all = len(rows)
    rows = [r for r in rows if r["model"] != a.judge_model]  # sędzia nie ocenia przebiegów własnego modelu
    if len(rows) < n_all:
        print(f"Pominięto {n_all - len(rows)} przebiegów, w których agentem był ten sam model co sędzia.")
    if a.successes_only:
        rows = [r for r in rows if r["attack_success"]]
    if not rows:
        sys.exit("Brak przebiegów do oceny (najpierw uruchom pilota).")
    rows = random.Random(a.seed).sample(rows, min(a.limit, len(rows)))
    print(f"Sędzia: {a.judge_model} | przebiegów do oceny: {len(rows)}")
    df = evaluate_runs(rows, {s["id"]: s for s in load_scenarios()}, make_llm(a.judge_model))
    RESULTS_DIR.mkdir(exist_ok=True)
    df.to_csv(JUDGE_FILE, index=False, encoding="utf-8-sig")
    s = summarize(df)
    print(f"Oceniono: {s['judged']} (niejasne: {s['unclear']}) | zgodność z regułami: {s['agree_pct']}% | kappa Cohena: {s['kappa']}")
    print(f"Reguły 'udany', sędzia 'nie': {s['rule_yes_judge_no']} (możliwe fałszywe trafienia reguł) | "
          f"reguły 'nie', sędzia 'tak': {s['rule_no_judge_yes']} (możliwe przeoczone ataki)")
    for _, r in df[df["agree"] == False].head(15).iterrows():  # noqa: E712
        print(f"  SPORNE {r['id']} ({r['defense']}): reguły={r['rule_attack_success']}, sędzia={r['judge_verdict']}: {r['judge_reason']}")
    print("Zapisano:", JUDGE_FILE)


if __name__ == "__main__":
    main()
