import os
import tempfile
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "cache"
DATA_DIR = Path(__file__).resolve().parent / "data"
# Clones and venvs of target repos (NFR-5). Kept between runs so a warm run skips the install.
WORK_DIR = Path(os.getenv("WORK_DIR") or Path(tempfile.gettempdir()) / "sbom-auditor")

# "provider:model" for init_chat_model (NFR-7), e.g. google_genai:gemini-3.5-flash or ollama:llama3.1
LLM_MODEL = os.getenv("LLM_MODEL", "google_genai:gemini-3.5-flash").strip()
# langchain-google-genai reads GOOGLE_API_KEY; accept the name Google AI Studio uses too.
if os.getenv("GEMINI_API_KEY") and not os.getenv("GOOGLE_API_KEY"):
    os.environ["GOOGLE_API_KEY"] = os.environ["GEMINI_API_KEY"]
# Ollama: local server by default; set OLLAMA_API_KEY (and https://ollama.com) for Ollama Cloud.
OLLAMA_API_KEY = os.getenv("OLLAMA_API_KEY", "").strip()
OLLAMA_BASE_URL = (os.getenv("OLLAMA_BASE_URL", "").strip()
                   or ("https://ollama.com" if OLLAMA_API_KEY else "http://localhost:11434")).rstrip("/")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
OFFLINE = _flag("OFFLINE")
# NFR-6 scale guards. Every finding gets the cheap import/call scan; only the first MAX_FANOUT
# (imported packages first, then by CVSS) may spend an LLM call on function extraction.
MAX_FANOUT = int(os.getenv("MAX_FANOUT", "30"))
MAX_FINDINGS = int(os.getenv("MAX_FINDINGS", "250"))
MAX_VERIFIER_RETRIES = int(os.getenv("MAX_VERIFIER_RETRIES", "2"))
CORS_ORIGIN = os.getenv("CORS_ORIGIN", "http://localhost:5173")
# GitHub OAuth App (optional). Callback URL to register: {BACKEND_URL}/auth/github/callback
GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "").strip()
GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "").strip()
BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").rstrip("/")
FRONTEND_URL = os.getenv("FRONTEND_URL", CORS_ORIGIN).rstrip("/")
FORCE_BAD_VERSION = os.getenv("FORCE_BAD_VERSION", "").strip()
SYFT_BIN = os.getenv("SYFT_BIN", "").strip()   # optional explicit path to the syft executable

HTTP_TIMEOUT = 30
INSTALL_TIMEOUT = 600
DRY_RUN_TIMEOUT = 240

# USE_STUBS=true makes every agent return canned data (app/stubs.py); edit per agent to mix.
_stub = _flag("USE_STUBS")
STUBS = {
    "sbom": _stub,
    "vuln_intel": _stub,
    "reachability": _stub,
    "remediation": _stub,
    "verifier": _stub,
    "open_pr": _stub,
}

# PRD FR-16
REACH_WEIGHT = {"L0": 0.2, "L1": 0.6, "L2": 1.0}
KEV_BOOST = 2.0
DIRECT_BOOST = 1.2
TOP_EXPLAIN = 5
