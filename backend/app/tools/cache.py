"""Disk cache for every external response (FR-9, NFR-2). Owner: backend."""
import hashlib
import json
from app.config import CACHE_DIR, OFFLINE


def _path(namespace: str, key: str):
    return CACHE_DIR / namespace / (hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")


def get(namespace: str, key: str):
    p = _path(namespace, key)
    return json.loads(p.read_text()) if p.exists() else None


def put(namespace: str, key: str, value) -> None:
    p = _path(namespace, key)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(value))


def offline() -> bool:
    return OFFLINE
