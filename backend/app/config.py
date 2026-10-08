import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "cache"
DATA_DIR = Path(__file__).resolve().parent / "data"

LLM_MODEL = os.getenv("LLM_MODEL", "anthropic:claude-haiku-5-5")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
OFFLINE = os.getenv("OFFLINE", "false").lower() == "true"
MAX_FANOUT = int(os.getenv("MAX_FANOUT", "30"))
MAX_VERIFIER_RETRIES = int(os.getenv("MAX_VERIFIER_RETRIES", "2"))
CORS_ORIGIN = os.getenv("CORS_ORIGIN", "http://localhost:5173")

# Flip each to False as the real implementation lands.
STUBS = {
    "sbom": True,
    "vuln_intel": True,
    "reachability": True,
    "triage": True,
    "remediation": True,
    "verifier": True,
    "open_pr": True,
}

# PRD FR-16
REACH_WEIGHT = {"L0": 0.2, "L1": 0.6, "L2": 1.0}
KEV_BOOST = 2.0
DIRECT_BOOST = 1.2
