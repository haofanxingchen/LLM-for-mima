"""Local differential-distinguisher game.

This is a deliberately small, CryptanalysisBench-inspired layer: instead of
claiming a full key-recovery attack, the agent must find a *differential
distinguisher* and prove it against a fresh key with a statistical test.

Scope and safety:

- GIFT-64 reduced rounds only (the cipher supports a ``rounds`` parameter);
- the key is stored locally in SQLite for the demo oracle; this is NOT a
  production security boundary and must not be exposed as a real oracle;
- a win means "the submitted input/output difference has a measured
  probability above the configured threshold", not "the cipher is broken".

The point is to give the LLM a verifiable end-to-end task:

    start game -> query oracle (optional) -> submit difference -> win/lose
"""

from __future__ import annotations

import datetime as dt
import json
import math
import random
import secrets
import sqlite3
from typing import Any, Dict, List, Optional

from . import evidence
from .ciphers.gift import GiftCipher
from .db import jload, query, query_one, utcnow

DEFAULT_SAMPLES = 30000


def _public(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    item.pop("key_hex", None)
    item["result"] = jload(item.pop("result_json", None), {})
    return item


def _row(conn: sqlite3.Connection, session: Any) -> Optional[Dict[str, Any]]:
    sql = "SELECT * FROM game_sessions WHERE id=?"
    params = (int(session),)
    if not str(session).isdigit():
        sql = "SELECT * FROM game_sessions WHERE cipher=? ORDER BY id DESC LIMIT 1"
        params = (str(session),)
    row = query_one(conn, sql, params)
    return dict(row) if row else None


def _gift(row: Dict[str, Any]) -> GiftCipher:
    try:
        key = bytes.fromhex(str(row["key_hex"]))
    except (TypeError, ValueError) as exc:
        raise ValueError("game session has an invalid key") from exc
    return GiftCipher(key, rounds=int(row["rounds"]))


def start(conn: sqlite3.Connection, cipher: str = "gift", rounds: int = 4,
          threshold_log2: Optional[float] = None, query_budget: int = 2000,
          samples: int = DEFAULT_SAMPLES, key_hex: Optional[str] = None) -> Dict[str, Any]:
    cipher = str(cipher or "gift").lower()
    if cipher != "gift":
        raise ValueError("differential game currently supports GIFT-64 only")
    rounds = int(rounds)
    if not 1 <= rounds <= 12:
        raise ValueError("rounds must be in 1..12")
    if key_hex:
        key = bytes.fromhex(key_hex)
        if len(key) != 16:
            raise ValueError("GIFT-64 key must be 16 bytes (32 hex chars)")
    else:
        key = secrets.token_bytes(16)
    threshold = float(threshold_log2) if threshold_log2 is not None else -4.0 * rounds
    cur = conn.execute(
        "INSERT INTO game_sessions "
        "(cipher,rounds,key_hex,query_budget,queries_used,threshold_log2,samples,status,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (cipher, rounds, key.hex(), max(0, int(query_budget)), 0, threshold,
         max(1000, int(samples)), "open", utcnow()),
    )
    conn.commit()
    row = _row(conn, int(cur.lastrowid))
    assert row is not None
    result = _public(row)
    result["instructions"] = (
        "Use the oracle to query chosen plaintexts, then submit input/output differences. "
        "A win requires the Wilson 95% lower bound of the measured differential probability "
        "to exceed threshold_log2."
    )
    return result


def query_oracle(conn: sqlite3.Connection, session: Any, plaintext_hex: str) -> Dict[str, Any]:
    row = _row(conn, session)
    if not row:
        raise ValueError(f"game session not found: {session}")
    if row.get("status") != "open":
        raise ValueError(f"game is not open: {row['status']}")
    if int(row.get("queries_used") or 0) >= int(row.get("query_budget") or 0):
        raise ValueError("query budget exhausted")
    try:
        block = bytes.fromhex(str(plaintext_hex))
    except ValueError as exc:
        raise ValueError("plaintext must be hex") from exc
    if len(block) != 8:
        raise ValueError("GIFT-64 plaintext must be 8 bytes (16 hex chars)")
    cipher = _gift(row)
    ct = cipher.encrypt_block(block)
    conn.execute("UPDATE game_sessions SET queries_used=queries_used+1 WHERE id=?", (row["id"],))
    conn.commit()
    return {
        "session_id": row["id"],
        "plaintext_hex": block.hex(),
        "ciphertext_hex": ct.hex(),
        "queries_used": int(row.get("queries_used") or 0) + 1,
        "query_budget": int(row.get("query_budget") or 0),
    }


def _wilson_lower(matches: int, samples: int, z: float = 1.96) -> float:
    if samples <= 0:
        return 0.0
    p = matches / float(samples)
    denom = 1.0 + z * z / samples
    center = (p + z * z / (2.0 * samples)) / denom
    margin = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * samples)) / samples) / denom
    return max(0.0, center - margin)


def _log2(value: float) -> Optional[float]:
    if value is None or value <= 0:
        return None
    return round(math.log2(value), 6)


def submit(conn: sqlite3.Connection, session: Any, input_diff: str, output_diff: str,
           samples: Optional[int] = None, seed: Optional[int] = None,
           record_evidence: bool = True) -> Dict[str, Any]:
    row = _row(conn, session)
    if not row:
        raise ValueError(f"game session not found: {session}")
    if row.get("status") != "open":
        raise ValueError(f"game is not open: {row['status']}")
    try:
        alpha = int(str(input_diff), 16)
        beta = int(str(output_diff), 16)
    except ValueError as exc:
        raise ValueError("input_diff/output_diff must be hex") from exc
    if not 0 <= alpha < (1 << 64) or not 0 <= beta < (1 << 64):
        raise ValueError("differences must fit in 64 bits")
    if alpha == 0:
        raise ValueError("input_diff must be non-zero")
    n = max(1000, min(int(samples or row.get("samples") or DEFAULT_SAMPLES), 2_000_000))
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    cipher = _gift(row)
    matches = 0
    for _ in range(n):
        x = rng.getrandbits(64)
        c1 = int.from_bytes(cipher.encrypt_block(x.to_bytes(8, "big")), "big")
        c2 = int.from_bytes(cipher.encrypt_block((x ^ alpha).to_bytes(8, "big")), "big")
        if c1 ^ c2 == beta:
            matches += 1
    p_hat = matches / float(n)
    lower = _wilson_lower(matches, n)
    threshold = float(row.get("threshold_log2") or -16.0)
    won = _log2(lower) is not None and _log2(lower) > threshold
    result = {
        "id": row["id"],
        "session_id": row["id"],
        "cipher": row["cipher"],
        "rounds": row["rounds"],
        "queries_used": int(row.get("queries_used") or 0),
        "query_budget": int(row.get("query_budget") or 0),
        "input_diff": f"{alpha:016x}",
        "output_diff": f"{beta:016x}",
        "samples": n,
        "matches": matches,
        "estimate": p_hat,
        "estimate_log2": _log2(p_hat),
        "ci_low": lower,
        "ci_low_log2": _log2(lower),
        "threshold_log2": threshold,
        "won": bool(won),
        "status": "won" if won else "lost",
        "note": "Win = 95% Wilson lower bound above threshold; not a key-recovery claim.",
    }
    conn.execute(
        "UPDATE game_sessions SET status=?, input_diff=?, output_diff=?, estimate_log2=?, "
        "ci_low_log2=?, result_json=?, finished_at=? WHERE id=?",
        (
            "won" if won else "lost", result["input_diff"], result["output_diff"],
            result["estimate_log2"], result["ci_low_log2"],
            json.dumps(result, ensure_ascii=False), utcnow(), row["id"],
        ),
    )
    conn.commit()
    if record_evidence:
        try:
            result["evidence_id"] = evidence.record_evidence(
                conn, "game_result", payload=result
            )
        except Exception:
            pass
    return result


def list_sessions(conn: sqlite3.Connection, limit: int = 50,
                  status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM game_sessions"
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_public(dict(r)) for r in query(conn, sql, params)]


def get_session(conn: sqlite3.Connection, session: Any) -> Optional[Dict[str, Any]]:
    row = _row(conn, session)
    return _public(row) if row else None


def to_markdown(item: Dict[str, Any]) -> str:
    lines = [
        f"# 差分区分器挑战 #{item.get('id') or item.get('session_id')}",
        "",
        f"- 算法/轮数：{item.get('cipher')} / {item.get('rounds')}",
        f"- 状态：{item.get('status')}",
        f"- 查询预算：{item.get('queries_used', '-')}/{item.get('query_budget', '-')}",
        f"- 阈值：2^({item.get('threshold_log2')})",
        f"- 样本数：{item.get('samples')}",
    ]
    if item.get("input_diff"):
        lines.extend([
            f"- 输入差分：`{item.get('input_diff')}`",
            f"- 输出差分：`{item.get('output_diff')}`",
            f"- 估计概率：2^({item.get('estimate_log2')})",
            f"- 95% 下界：2^({item.get('ci_low_log2')})",
        ])
    lines.append("")
    lines.append("> 这是本地统计挑战，不是生产安全 oracle；win 不等于完整密钥恢复。")
    return "\n".join(lines)
