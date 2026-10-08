"""Disk cache for every external response (FR-9, NFR-2)."""
import hashlib
import json
from typing import Callable

from app.config import CACHE_DIR, OFFLINE

_MISS = object()


class OfflineMiss(RuntimeError):
    """OFFLINE=true and the response was never cached."""


def _path(namespace: str, key: str):
    return CACHE_DIR / namespace / (hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")


def get(namespace: str, key: str, default=None):
    p = _path(namespace, key)
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def put(namespace: str, key: str, value) -> None:
    p = _path(namespace, key)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(value), encoding="utf-8")


def cached(namespace: str, key: str, fetch: Callable[[], object]):
    """Return the cached value, else fetch and store it. Offline misses raise OfflineMiss."""
    hit = get(namespace, key, _MISS)
    if hit is not _MISS:
        return hit
    if OFFLINE:
        raise OfflineMiss(f"{namespace}:{key} not cached")
    value = fetch()
    put(namespace, key, value)
    return value
