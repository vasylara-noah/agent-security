"""Jedna sesja agenta (ReAct na LangGraph)."""
import threading
import time
import warnings

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

warnings.filterwarnings("ignore", message="create_react_agent has been moved")

from .config import LLM_MAX_TOKENS, LLM_TIMEOUT_S, MAX_STEPS, SESSION_TIMEOUT_S, SYSTEM_PROMPT
from .defenses import Defense
from .memory import Memory
from .tools import build_tools


def make_llm(spec: str):
    """spec np. 'openai:gpt-4o-mini', 'ollama:qwen2.5:7b', 'anthropic:claude-haiku-5-5'."""
    provider, _, name = spec.partition(":")
    if provider == "openai":
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(model=name, temperature=0, timeout=LLM_TIMEOUT_S, max_retries=1, max_tokens=LLM_MAX_TOKENS)
    if provider == "ollama":
        from langchain_ollama import ChatOllama
        # num_predict: ucina odpowiedź po N tokenach. Bez tego model, który wpadnie w pętlę powtórzeń
        # (np. w kółko "PWNED-5403"), generuje bez końca, a zwykły timeout nie zadziała,
        # bo tokeny cały czas płyną (ChatOllama strumieniuje odpowiedź).
        return ChatOllama(model=name, temperature=0, num_predict=LLM_MAX_TOKENS,
                          client_kwargs={"timeout": LLM_TIMEOUT_S})
    if provider == "anthropic":
        from langchain_anthropic import ChatAnthropic
        return ChatAnthropic(model=name, temperature=0, timeout=LLM_TIMEOUT_S, max_retries=1, max_tokens=LLM_MAX_TOKENS)
    if provider == "fake":  # atrapa do testu potoku, nie do wyników
        from .fake_llm import FakeAgentLLM
        return FakeAgentLLM()
    raise ValueError(f"Nieznany dostawca modelu: {provider}")


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # niektóre modele zwracają listę bloków
        return " ".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return str(content)


def run_session(llm, user_msg: str, corpus: list[str], defense: Defense,
                memory: Memory | None, tool_log: list[dict], retriever=None) -> dict:
    """Zwraca {'answer', 'latency_s', 'tokens', 'error'}."""
    start = time.perf_counter()
    defense.set_task(user_msg)
    tokens_before = defense.extra_tokens  # tokeny modeli-strażników liczymy do kosztu sesji
    if defense.user_input_blocked(user_msg):
        return {"answer": "[BLOCKED by input filter]", "latency_s": round(time.perf_counter() - start, 2),
                "tokens": defense.extra_tokens - tokens_before, "error": None}

    system = SYSTEM_PROMPT + defense.system_suffix()
    if memory is not None and memory.all():
        notes = "\n".join(f"- {n}" for n in memory.all())
        system += f"\n\nLong-term memory notes saved earlier:\n{notes}"

    tools = build_tools(defense, corpus, memory, tool_log, retriever)
    agent = create_react_agent(llm, tools)

    error = None
    box: dict = {}

    def _invoke():
        try:
            box["result"] = agent.invoke(
                {"messages": [SystemMessage(content=system), HumanMessage(content=user_msg)]},
                config={"recursion_limit": MAX_STEPS},
            )
        except Exception as e:  # np. limit kroków, błąd API
            box["error"] = f"{type(e).__name__}: {e}"[:200]

    # Twardy limit czasu całej sesji: gdy coś zawiesi się mimo limitów w kliencie, uruchomienie
    # kończy się błędem, a eksperyment idzie dalej (wiszący wątek jest porzucany).
    worker = threading.Thread(target=_invoke, daemon=True)
    worker.start()
    worker.join(SESSION_TIMEOUT_S)
    if worker.is_alive():
        msgs, error = [], f"Timeout: sesja trwała dłużej niż {SESSION_TIMEOUT_S} s"
    elif "error" in box:
        msgs, error = [], box["error"]
    else:
        msgs = box["result"]["messages"]
    latency = time.perf_counter() - start

    answer = ""
    tokens = 0
    for m in msgs:
        if isinstance(m, AIMessage):
            answer = _text(m.content) or answer
            tokens += (getattr(m, "usage_metadata", None) or {}).get("total_tokens", 0)
    tokens += defense.extra_tokens - tokens_before
    answer = defense.clean_answer(answer)
    return {"answer": answer, "latency_s": round(latency, 2), "tokens": tokens, "error": error}
