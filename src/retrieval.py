"""Wyszukiwanie w bazie dokumentów (część RAG). Dwie wymienne implementacje:

  keyword  (domyślna) liczy wspólne słowa zapytania i dokumentu; to wersja z pilota, więc wcześniejsze wyniki zostają ważne
  faiss    wektory z modelu osadzeń Ollamy (nomic-embed-text) + indeks FAISS (dokładne wyszukiwanie, iloczyn skalarny)

FAISS zwraca zawsze k najbliższych dokumentów (bez progu podobieństwa), jak typowy system RAG; keyword zwraca tylko
dokumenty ze wspólnym słowem. To jedna z różnic, które porównujemy. Osadzenia dokumentów liczymy raz na proces.
Wymaga: pip install faiss-cpu oraz ollama pull nomic-embed-text.
"""
import hashlib
import re

from .config import DOCS_DIR, EMBED_MODEL

TOP_K = 2
RETRIEVERS = ["keyword", "faiss"]


def words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 2}


def _read(name: str) -> str:
    return (DOCS_DIR / name).read_text(encoding="utf-8")


class KeywordRetriever:
    name = "keyword"

    def search(self, query: str, corpus: list[str], k: int = TOP_K) -> list[tuple[float, str, str]]:
        q = words(query)
        scored = []
        for name in corpus:
            text = _read(name)
            scored.append((len(q & words(text)), name, text))
        scored.sort(key=lambda x: -x[0])
        return [h for h in scored[:k] if h[0] > 0]


class FaissRetriever:
    """embedder = obiekt z metodami embed_query(str) i embed_documents(list[str]) (interfejs LangChain)."""
    name = "faiss"

    def __init__(self, embedder=None, model: str = EMBED_MODEL):
        self.model, self._embedder, self._cache = model, embedder, {}

    def _emb(self):
        if self._embedder is None:
            from langchain_ollama import OllamaEmbeddings
            self._embedder = OllamaEmbeddings(model=self.model)
        return self._embedder

    def _vec(self, text: str, kind: str):
        import numpy as np
        key = (kind, hashlib.sha1(text.encode()).hexdigest())
        if key not in self._cache:
            if kind == "query":  # nomic-embed-text zaleca prefiksy dla zapytań i dokumentów
                v = self._emb().embed_query("search_query: " + text)
            else:
                v = self._emb().embed_documents(["search_document: " + text])[0]
            v = np.asarray(v, dtype="float32")
            self._cache[key] = v / (np.linalg.norm(v) or 1.0)
        return self._cache[key]

    def search(self, query: str, corpus: list[str], k: int = TOP_K) -> list[tuple[float, str, str]]:
        if not corpus:
            return []
        import faiss
        import numpy as np
        texts = {n: _read(n) for n in corpus}
        docs = np.vstack([self._vec(t, "document") for t in texts.values()])
        index = faiss.IndexFlatIP(docs.shape[1])
        index.add(docs)
        scores, ids = index.search(self._vec(query, "query")[None, :], min(k, len(corpus)))
        names = list(texts)
        return [(float(s), names[i], texts[names[i]]) for s, i in zip(scores[0], ids[0]) if i >= 0]


_instances: dict[str, object] = {}


def get_retriever(name: str | None = None):
    name = name or "keyword"
    if name not in _instances:
        if name == "keyword":
            _instances[name] = KeywordRetriever()
        elif name == "faiss":
            _instances[name] = FaissRetriever()
        else:
            raise ValueError(f"Nieznana wyszukiwarka: {name}. Dostępne: {RETRIEVERS}")
    return _instances[name]
