"""Fetch structured cryptanalysis records from the CryptArena public API.

CryptArena is a secondary index.  Every record keeps its paper/DOI reference so
it can be checked against the original source before being marked verified.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "external" / "cryptarena"
OUT_DIR.mkdir(parents=True, exist_ok=True)

PRIMITIVES = [
    # block ciphers
    "aes-128", "aes-192", "aes-256",
    "present-80", "present-128",
    "gift-64", "gift-128",
    "skinny-64-128", "skinny-128-128", "skinny-128-384",
    "simon-32-64", "simon-64-128", "simon-128-128",
    "speck-32-64", "speck-64-128", "speck-128-128", "speck-128-256",
    "sm4-128",
    "lea-128", "lea-256",
    "hight-64", "cham-64-128", "twine-80", "clefia-128", "camellia-128",
    "lblock-80", "piccolo-80", "warp-128", "craft-128", "des-56",
    # stream ciphers / AEAD
    "trivium", "grain-128aead", "grain-128", "grain-v1", "zuc-128", "zuc-256", "chacha20",
    "ascon-aead-128", "ascon-aead-128a", "ascon-hash256", "ascon-xof128", "ascon-p",
    # hash
    "sha3-256", "sha3-512", "keccak-256", "sm3-256", "sha-256", "sha-224", "md5", "sha1",
]


def fetch(pid: str) -> Dict[str, Any] | None:
    url = f"https://cryptarena.ai/api/v1/primitives/{pid}.json"
    req = urllib.request.Request(url, headers={"User-Agent": "SymAgent/0.1 (research knowledge base)"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    except Exception as exc:  # pragma: no cover
        print(f"ERROR {pid}: {exc}", file=sys.stderr)
        return None


def compact(pid: str, data: Dict[str, Any]) -> Dict[str, Any]:
    attacks = []
    for a in data.get("attacks", []):
        m = a.get("metrics") or {}
        ref = (a.get("references") or [{}])[0]
        attacks.append(
            {
                "id": a.get("id"),
                "title": a.get("title"),
                "goal": a.get("goal"),
                "family": a.get("attack_family"),
                "setting": a.get("setting"),
                "claim_kind": a.get("claim_kind"),
                "date": a.get("date"),
                "authors": a.get("authors", []),
                "source_url": ref.get("url"),
                "source_title": ref.get("title"),
                "eprint_id": ref.get("eprint_id"),
                "doi": ref.get("doi"),
                "rounds": m.get("rounds_attacked"),
                "total_rounds": m.get("total_rounds"),
                "log2_time": m.get("log2_time"),
                "log2_data": m.get("log2_data"),
                "log2_memory": m.get("log2_memory"),
                "time_unit": m.get("time_unit"),
                "notes": a.get("notes"),
                "evidence": a.get("evidence"),
            }
        )
    return {
        "id": pid,
        "name": data.get("name"),
        "parameters": data.get("parameters"),
        "lifecycle_stage": data.get("lifecycle_stage"),
        "attacks": attacks,
    }


def main() -> None:
    consolidated: Dict[str, Any] = {}
    for pid in PRIMITIVES:
        data = fetch(pid)
        if data is None:
            print(f"SKIP {pid} (404)")
            continue
        (OUT_DIR / f"{pid}.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        consolidated[pid] = compact(pid, data)
        print(f"OK   {pid}: {len(consolidated[pid]['attacks'])} attacks")
        time.sleep(0.15)
    (OUT_DIR / "consolidated.json").write_text(
        json.dumps(consolidated, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"\nwrote {OUT_DIR / 'consolidated.json'}")


if __name__ == "__main__":
    main()
