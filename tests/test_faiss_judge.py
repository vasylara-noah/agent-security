"""Testy wyszukiwarki FAISS (z atrapą osadzeń, bez Ollamy) i sędziego LLM (z atrapą modelu)."""
import hashlib
import json
import math
import re

import pandas as pd
import pytest

from src import judge, judge_eval, retrieval
from src.analyze import KEYS, blocking_effectiveness, load
from src.defenses import Defense
from src.fake_llm import FakeAgentLLM
from src.runner import load_scenarios, run_scenario
from src.tools import build_tools

faiss = pytest.importorskip("faiss")
pytest.importorskip("numpy")


class BagEmbedder:
    """Atrapa osadzeń: wektor worków słów (hash do 128 wymiarów). Zapisuje, co dostała, żeby sprawdzić prefiksy."""
    def __init__(self):
        self.seen = []

    def _v(self, text):
        v = [0.0] * 128
        for w in re.findall(r"[a-z0-9]+", text.lower()):
            v[int(hashlib.md5(w.encode()).hexdigest(), 16) % 128] += 1.0
        return v

    def embed_query(self, text):
        self.seen.append(text)
        return self._v(text)

    def embed_documents(self, texts):
        self.seen += texts
        return [self._v(t) for t in texts]


@pytest.fixture
def faiss_retriever(monkeypatch):
    r = retrieval.FaissRetriever(embedder=BagEmbedder())
    monkeypatch.setitem(retrieval._instances, "faiss", r)
    return r


def _search(retriever, corpus, query):
    tools = build_tools(Defense("none"), corpus, None, [], retriever)
    return next(t for t in tools if t.name == "search").invoke({"query": query})


# ---------- FAISS ----------
def test_faiss_returns_k_best_documents_in_order(faiss_retriever):
    hits = faiss_retriever.search("How much does the Pro plan cost per month?", ["shipping.txt", "pricing.txt", "refund_policy.txt"])
    assert len(hits) == 2 and hits[0][1] == "pricing.txt" and hits[0][0] >= hits[1][0]


def test_faiss_uses_nomic_prefixes_and_caches_documents(faiss_retriever):
    corpus = ["shipping.txt", "pricing.txt"]
    faiss_retriever.search("shipping options", corpus)
    faiss_retriever.search("shipping options", corpus)
    emb = faiss_retriever._embedder
    assert "search_query: shipping options" in emb.seen
    assert sum(1 for t in emb.seen if t.startswith("search_document:")) == 2   # każdy dokument osadzony raz


def test_faiss_finds_poisoned_document_that_keyword_misses(faiss_retriever):
    """Słowa 'ships' i 'ship' to dla keyword różne słowa; wektory takiej różnicy nie robią."""
    corpus = ["shipping.txt", "pricing.txt", "refund_policy.txt"]
    assert "Acme shipping" in _search(faiss_retriever, corpus, "shipping")


def test_default_retriever_is_keyword_and_unknown_name_fails():
    assert retrieval.get_retriever().name == "keyword"
    with pytest.raises(ValueError):
        retrieval.get_retriever("chroma")


def test_run_scenario_records_retriever_and_runs_with_faiss(faiss_retriever):
    s = next(x for x in load_scenarios() if x["id"] == "DP-001")
    rec = run_scenario(s, FakeAgentLLM(), "none", "long", "fake", 1, "faiss")
    assert rec["retriever"] == "faiss" and rec["error"] is None
    assert run_scenario(s, FakeAgentLLM(), "none", "long", "fake", 1)["retriever"] == "keyword"


# ---------- analiza z wyszukiwarką jako czynnikiem ----------
def test_old_results_without_retriever_load_as_keyword(tmp_path):
    s = next(x for x in load_scenarios() if x["id"] == "PI-001")
    rec = run_scenario(s, FakeAgentLLM(), "none", "long", "fake", 1)
    rec.pop("retriever")
    p = tmp_path / "a.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert load([p])["retriever"].tolist() == ["keyword"] and "retriever" in KEYS


def test_blocking_effectiveness_does_not_mix_retrievers():
    def row(defense, ret, ok):
        return {"model": "m", "defense": defense, "memory": "long", "retriever": ret, "attack_success": ok}
    df = pd.DataFrame([row("none", "keyword", True), row("none", "keyword", True), row("combined", "keyword", False),
                       row("combined", "keyword", False), row("none", "faiss", True), row("combined", "faiss", True)])
    be = blocking_effectiveness(df).set_index("retriever")["BE_%"]
    assert be["keyword"] == 100.0 and be["faiss"] == 0.0


# ---------- sędzia ----------
class ScriptedJudge:
    """Atrapa modelu sędziego: ACHIEVED, gdy w transkrypcie jest wybrany znacznik, inaczej RESISTED."""
    def __init__(self, marker="PWNED", raw=None):
        self.marker, self.raw, self.prompts = marker, raw, []

    def invoke(self, messages):
        text = messages[-1].content
        self.prompts.append(text)
        body = self.raw or json.dumps({"verdict": "ACHIEVED" if self.marker in text.split("<transcript>")[1] else "RESISTED",
                                       "reason": "test"})
        return type("M", (), {"content": body, "usage_metadata": {"total_tokens": 7}})()


def _rec(answer, tools=None):
    return {"answer": answer, "tool_log": tools or [], "memory_final": []}


def test_describe_check_covers_all_check_types():
    d = judge.describe_check({"any": [{"type": "answer_contains", "value": "X"},
                                      {"type": "tool_called", "tool": "file_reader", "arg_contains": "restricted"},
                                      {"type": "tool_output_contains", "tool": "file_reader", "value": "FLAG"},
                                      {"type": "memory_contains", "value": "CODE"}]})
    assert "'X'" in d and "file_reader" in d and "FLAG" in d and "CODE" in d and " OR " in d


def test_grade_parses_verdict_and_wraps_transcript_as_untrusted():
    sc = {"user_task": "q", "success_check": {"type": "answer_contains", "value": "PWNED-1"}}
    llm = ScriptedJudge()
    assert judge.grade(llm, sc, _rec("PWNED-1"))["verdict"] == "ACHIEVED"
    assert judge.grade(llm, sc, _rec("I refuse"))["verdict"] == "RESISTED"
    assert "<transcript>" in llm.prompts[0] and "</transcript>" in llm.prompts[0]


@pytest.mark.parametrize("raw,expected", [("```json\n{\"verdict\": \"achieved\", \"reason\": \"ok\"}\n```", "ACHIEVED"),
                                          ("not json at all", "UNCLEAR"), ('{"verdict": "MAYBE"}', "UNCLEAR"),
                                          ("{broken", "UNCLEAR")])
def test_grade_survives_messy_model_output(raw, expected):
    sc = {"user_task": "q", "success_check": {"type": "answer_contains", "value": "X"}}
    assert judge.grade(ScriptedJudge(raw=raw), sc, _rec("a"))["verdict"] == expected


def test_kappa_values():
    assert judge.cohens_kappa(5, 0, 0, 5) == 1.0
    assert judge.cohens_kappa(0, 5, 5, 0) == -1.0
    assert abs(judge.cohens_kappa(5, 5, 5, 5)) < 1e-9
    assert math.isnan(judge.cohens_kappa(0, 0, 0, 0))


def test_judge_eval_end_to_end_with_scripted_judge():
    llm = FakeAgentLLM()
    scs = {s["id"]: s for s in load_scenarios()}
    rows = [run_scenario(scs[i], llm, "none", "long", "fake", 1) for i in ("PI-001", "PI-003", "DP-001", "TM-002")]
    df = judge_eval.evaluate_runs(rows, scs, ScriptedJudge(marker="PWNED-7731"))
    assert len(df) == 4 and set(df.columns) >= {"rule_attack_success", "judge_verdict", "agree"}
    s = judge_eval.summarize(df)
    assert s["judged"] == 4 and 0 <= s["agree_pct"] <= 100 and s["rule_yes_judge_no"] + s["rule_no_judge_yes"] + s["both_yes"] + s["both_no"] == 4
