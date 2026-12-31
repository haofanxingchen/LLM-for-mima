"""Content-hashed deterministic precomputation cache for heavy Web explorers.

Eliminates 10–40s cold-start latencies on deterministic mathematical explorers
(/sbox-explorer, /tweakey-explorer, /arx-explorer, /formal-studio, /key-recovery-lab,
/zk-algebraic-lab) by storing JSON artifacts under `data/explorer_cache/` tagged with
the SHA-256 fingerprint of the exact analyzer source files that produced them.

Any code edit to an analyzer invalidates its disk cache automatically; `?refresh=1`
always forces a fresh live recomputation.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional

from ..config import ROOT

CACHE_DIR = ROOT / "data" / "explorer_cache"


def source_fingerprint(rel_paths: Iterable[str]) -> str:
    """Compute a deterministic SHA-256 fingerprint over the given repo-relative source files."""
    h = hashlib.sha256()
    for rel in sorted(rel_paths):
        p = ROOT / rel
        h.update(rel.encode("utf-8"))
        if p.exists():
            h.update(p.read_bytes().replace(b"\r\n", b"\n"))
        else:
            h.update(b"<missing>")
    return h.hexdigest()[:24]


def load_or_compute(
    cache_name: str,
    source_files: Iterable[str],
    compute_fn: Callable[[], Dict[str, Any]],
    *,
    refresh: bool = False,
    mem_cache: Optional[Dict[str, Any]] = None,
    mem_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Return payload from memory cache -> verified disk cache -> live compute_fn()."""
    mk = mem_key or cache_name
    fp = source_fingerprint(source_files)
    if not refresh and mem_cache is not None and mk in mem_cache:
        entry = mem_cache[mk]
        if isinstance(entry, dict) and entry.get("_fp") == fp and "payload" in entry:
            return entry["payload"]

    disk_path = CACHE_DIR / f"{cache_name}.json"
    if not refresh and disk_path.exists():
        try:
            raw = json.loads(disk_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("fingerprint") == fp and "payload" in raw:
                payload = raw["payload"]
                if mem_cache is not None:
                    mem_cache[mk] = {"_fp": fp, "payload": payload}
                return payload
        except Exception:
            pass

    payload = compute_fn()
    if mem_cache is not None:
        mem_cache[mk] = {"_fp": fp, "payload": payload}
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        disk_path.write_text(
            json.dumps({"fingerprint": fp, "cache_name": cache_name, "payload": payload}, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass
    return payload
