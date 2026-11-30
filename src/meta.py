"""Metadane uruchomienia: z nich da się odtworzyć eksperyment (plan badań, rozdz. 2.4, pkt 4).

Zapisuje results/<znacznik>.meta.json: wersje bibliotek, commit gita, skróty plików scenariuszy i dokumentów,
prompt systemowy, limit kroków i parametry uruchomienia (model, zabezpieczenia, powtórzenia, zbiór).
"""
import hashlib
import json
import platform
import subprocess
import sys
import time
from importlib import metadata
from pathlib import Path

from .config import DOCS_DIR, FILES_DIR, MAX_STEPS, RESULTS_DIR, ROOT, SCENARIOS_DIR, SYSTEM_PROMPT


def _sha(paths) -> str:
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.name.encode() + p.read_bytes())
    return h.hexdigest()[:16]


def _version(pkg: str) -> str:
    try:
        return metadata.version(pkg)
    except metadata.PackageNotFoundError:
        return "brak"


def _git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def collect(**run) -> dict:
    return {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0], "platform": platform.platform(),
        "packages": {p: _version(p) for p in ("langgraph", "langchain-core", "langchain-ollama", "pandas")},
        "git_commit": _git("rev-parse", "--short", "HEAD") or "brak", "git_dirty": bool(_git("status", "--porcelain")),
        "scenarios_sha": _sha(SCENARIOS_DIR.glob("*.json")),
        "docs_sha": _sha(DOCS_DIR.glob("*.txt")),
        "files_sha": _sha(p for p in FILES_DIR.rglob("*") if p.is_file()),
        "system_prompt_sha": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest()[:16],
        "max_steps": MAX_STEPS, "temperature": 0,
        "run": run,
    }


def write(stamp: str, **run) -> Path:
    RESULTS_DIR.mkdir(exist_ok=True)
    path = RESULTS_DIR / f"{stamp}.meta.json"
    path.write_text(json.dumps(collect(**run), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def load_all() -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(RESULTS_DIR.glob("*.meta.json"))]
