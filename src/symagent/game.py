"""Client for the local game controller.

The controller process (``symagent.game_controller``) owns keys/seeds in memory;
SQLite only stores public session metadata and results.  CLI/tests can use an
in-process controller via ``SYMAGENT_GAME_INPROC=1`` for speed.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from . import evidence
from .config import DATA_DIR, ROOT
from .db import jload, query, query_one, utcnow

GAME_TYPES = ("differential", "tkr", "ind-cpa")
DEFAULT_SAMPLES = 30000


# ---------------------------------------------------------------------------
# Controller transport
# ---------------------------------------------------------------------------

def _inproc() -> bool:
    return os.environ.get("SYMAGENT_GAME_INPROC") == "1"


def _config_path() -> Path:
    return DATA_DIR / "game-controller.json"


def _token() -> str:
    env_token = os.environ.get("SYMAGENT_GAME_TOKEN")
    if env_token:
        return env_token
    path = _config_path()
    if path.exists():
        try:
            return str(json.loads(path.read_text(encoding="utf-8")).get("token") or "")
        except Exception:
            return ""
    return ""


def _loopback_proxies(url: str) -> Optional[Dict[str, Optional[str]]]:
    """Never route local loopback game-controller RPCs through an external HTTP proxy."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        host = ""
    if host in ("127.0.0.1", "localhost", "::1"):
        return {"http": None, "https": None}
    return None


def _health(url: str) -> bool:
    try:
        response = requests.get(f"{url}/health", timeout=1.0, proxies=_loopback_proxies(url))
        return response.status_code == 200 and bool(response.json().get("ok"))
    except Exception:
        return False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_process() -> str:
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    token = os.environ.get("SYMAGENT_GAME_TOKEN") or secrets.token_hex(16)
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")])
    flags = 0
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        [sys.executable, "-m", "symagent.game_controller", "--port", str(port),
         "--token", token],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )
    for _ in range(50):
        if _health(url):
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            _config_path().write_text(
                json.dumps({"url": url, "pid": proc.pid, "token": token,
                            "started_at": utcnow()}),
                encoding="utf-8",
            )
            return url
        time.sleep(0.1)
    try:
        proc.terminate()
    except Exception:
        pass
    raise RuntimeError("game controller did not start; run `symagent game-controller` manually")


def _url() -> str:
    if _inproc():
        return "inproc://"
    env_url = os.environ.get("SYMAGENT_GAME_URL")
    if env_url:
        return env_url.rstrip("/")
    path = _config_path()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            url = str(data.get("url") or "").rstrip("/")
            if url and _health(url):
                return url
        except Exception:
            pass
    return _start_process()


def _post(path: str, payload: Dict[str, Any], timeout: float = 300.0) -> Dict[str, Any]:
    if _inproc():
        from . import game_controller

        parts = [p for p in path.strip("/").split("/") if p]
        if parts == ["sessions"]:
            return game_controller.STATE.create(payload)
        if len(parts) == 3 and parts[0] == "sessions":
            sid, action = parts[1], parts[2]
            if action == "query":
                return game_controller.STATE.query(sid, payload)
            if action == "submit":
                return game_controller.STATE.submit_differential(sid, payload)
            if action == "submit-key":
                return game_controller.STATE.submit_key(sid, payload)
            if action == "challenge":
                return game_controller.STATE.challenge(sid, payload)
            if action == "guess":
                return game_controller.STATE.guess(sid, payload)
        raise ValueError(f"unsupported controller path: {path}")
    url = _url()
    headers = {}
    token = _token()
    if token:
        headers["X-Game-Token"] = token
    try:
        response = requests.post(
            f"{url}{path}", json=payload, headers=headers, timeout=timeout, proxies=_loopback_proxies(url)
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"game controller request failed: {exc}") from exc
    try:
        data = response.json()
    except ValueError as exc:
        raise RuntimeError(f"game controller returned non-JSON: {response.text[:500]}") from exc
    if response.status_code >= 400 or data.get("error"):
        raise ValueError(str(data.get("error") or f"controller HTTP {response.status_code}"))
    return data


def controller_status() -> Dict[str, Any]:
    if _inproc():
        from . import game_controller

        return {"mode": "inproc", "sessions": len(game_controller.STATE.list())}
    try:
        url = _url()
        response = requests.get(f"{url}/health", timeout=2.0, proxies=_loopback_proxies(url))
        return {"mode": "http", "url": url, **response.json()}
    except Exception as exc:
        return {"mode": "http", "ok": False, "error": str(exc)}


def stop_controller() -> Dict[str, Any]:
    if _inproc():
        return {"ok": True, "mode": "inproc", "note": "nothing to stop"}
    path = _config_path()
    if not path.exists():
        return {"ok": False, "error": "no controller config"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        url = str(data.get("url") or "").rstrip("/")
        token = str(data.get("token") or "")
        if url:
            headers = {"X-Game-Token": token} if token else {}
            requests.post(f"{url}/stop", json={}, headers=headers, timeout=2.0, proxies=_loopback_proxies(url))
        path.unlink(missing_ok=True)
        return {"ok": True, "url": url, "pid": data.get("pid")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Local metadata (no keys)
# ---------------------------------------------------------------------------

def _public(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    item.pop("key_hex", None)
    item["result"] = jload(item.pop("result_json", None), {})
    return item


def _local_row(conn, session: Any) -> Dict[str, Any]:
    text = str(session)
    if text.isdigit():
        row = query_one(conn, "SELECT * FROM game_sessions WHERE id=?", (int(text),))
    else:
        row = query_one(conn, "SELECT * FROM game_sessions WHERE controller_session=?", (text,))
    if not row:
        raise ValueError(f"game session not found: {session}")
    return dict(row)


def _insert_local(conn, info: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    cur = conn.execute(
        "INSERT INTO game_sessions "
        "(cipher,rounds,key_hex,query_budget,queries_used,threshold_log2,samples,status,"
        "game_type,controller_url,controller_session,variant,key_bits,trials,wins,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            info.get("cipher"), info.get("rounds"), None,
            int(info.get("query_budget") or 0), int(info.get("queries_used") or 0),
            info.get("threshold_log2"), int(info.get("samples") or DEFAULT_SAMPLES),
            info.get("status") or "open", info.get("game_type") or "differential",
            _url() if not _inproc() else "inproc://", str(info.get("controller_session")),
            info.get("variant"), info.get("key_bits"), int(info.get("trials") or 20),
            int(info.get("wins") or 0), utcnow(),
        ),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM game_sessions WHERE id=?", (int(cur.lastrowid),))
    assert row is not None
    result = _public(dict(row))
    result["controller_session"] = info.get("controller_session")
    result["instructions"] = (
        "Use the oracle for chosen plaintexts, then submit. Differential wins require the "
        "Wilson 95% lower bound above threshold; TKR uses a scaled key space; IND-CPA is a "
        "20-trial guess game. This is a local research game, not a production oracle."
    )
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def start(conn, game_type: str = "differential", cipher: str = "gift",
          rounds: int = 4, variant: Optional[str] = None,
          key_bits: Optional[int] = None, threshold_log2: Optional[float] = None,
          query_budget: int = 2000, samples: int = DEFAULT_SAMPLES,
          trials: int = 20, key_hex: Optional[str] = None) -> Dict[str, Any]:
    game_type = str(game_type or "differential").lower()
    if game_type not in GAME_TYPES:
        raise ValueError(f"game_type must be one of {GAME_TYPES}")
    payload = {
        "game_type": game_type,
        "cipher": cipher,
        "rounds": int(rounds),
        "variant": variant,
        "key_bits": key_bits,
        "threshold_log2": threshold_log2,
        "query_budget": int(query_budget),
        "samples": int(samples),
        "trials": int(trials),
    }
    if key_hex:
        payload["key_hex"] = key_hex
    info = _post("/sessions", payload)
    return _insert_local(conn, info, payload)


def query_oracle(conn, session: Any, plaintext_hex: str) -> Dict[str, Any]:
    row = _local_row(conn, session)
    url = row.get("controller_url") or ""
    controller_id = row.get("controller_session") or row["id"]
    if _inproc():
        from . import game_controller

        result = game_controller.STATE.query(str(controller_id), {"plaintext": plaintext_hex})
    else:
        result = _post(f"/sessions/{controller_id}/query", {"plaintext": plaintext_hex})
    conn.execute(
        "UPDATE game_sessions SET queries_used=queries_used+1 WHERE id=?", (row["id"],)
    )
    conn.commit()
    result["session_id"] = row["id"]
    return result


def submit(conn, session: Any, input_diff: str, output_diff: str,
           samples: Optional[int] = None, seed: Optional[int] = None,
           record_evidence: bool = True) -> Dict[str, Any]:
    row = _local_row(conn, session)
    controller_id = row.get("controller_session") or row["id"]
    payload = {"input_diff": input_diff, "output_diff": output_diff,
               "samples": samples, "seed": seed}
    if _inproc():
        from . import game_controller

        result = game_controller.STATE.submit_differential(str(controller_id), payload)
    else:
        result = _post(f"/sessions/{controller_id}/submit", payload)
    conn.execute(
        "UPDATE game_sessions SET status=?, input_diff=?, output_diff=?, estimate_log2=?, "
        "ci_low_log2=?, result_json=?, finished_at=? WHERE id=?",
        (
            result.get("status"), result.get("input_diff"), result.get("output_diff"),
            result.get("estimate_log2"), result.get("ci_low_log2"),
            json.dumps(result, ensure_ascii=False), utcnow(), row["id"],
        ),
    )
    conn.commit()
    result["id"] = row["id"]
    result.update({
        "game_type": row.get("game_type") or "differential",
        "cipher": row.get("cipher"),
        "rounds": row.get("rounds"),
        "queries_used": row.get("queries_used"),
        "query_budget": row.get("query_budget"),
    })
    if record_evidence:
        try:
            result["evidence_id"] = evidence.record_evidence(
                conn, "game_result", payload=result
            )
        except Exception:
            pass
    return result


def submit_key(conn, session: Any, key_hex: str,
               record_evidence: bool = True) -> Dict[str, Any]:
    row = _local_row(conn, session)
    controller_id = row.get("controller_session") or row["id"]
    payload = {"key_hex": key_hex}
    if _inproc():
        from . import game_controller

        result = game_controller.STATE.submit_key(str(controller_id), payload)
    else:
        result = _post(f"/sessions/{controller_id}/submit-key", payload)
    conn.execute(
        "UPDATE game_sessions SET status=?, result_json=?, finished_at=? WHERE id=?",
        (
            result.get("status"), json.dumps(result, ensure_ascii=False),
            utcnow(), row["id"],
        ),
    )
    conn.commit()
    result["id"] = row["id"]
    result.update({
        "game_type": row.get("game_type") or "differential",
        "cipher": row.get("cipher"),
        "rounds": row.get("rounds"),
        "key_bits": row.get("key_bits"),
        "queries_used": row.get("queries_used"),
        "query_budget": row.get("query_budget"),
    })
    if record_evidence:
        try:
            result["evidence_id"] = evidence.record_evidence(
                conn, "game_result", payload=result
            )
        except Exception:
            pass
    return result


def challenge(conn, session: Any, m0: str, m1: str) -> Dict[str, Any]:
    row = _local_row(conn, session)
    controller_id = row.get("controller_session") or row["id"]
    payload = {"m0": m0, "m1": m1}
    if _inproc():
        from . import game_controller

        return game_controller.STATE.challenge(str(controller_id), payload)
    return _post(f"/sessions/{controller_id}/challenge", payload)


def guess(conn, session: Any, bit: int) -> Dict[str, Any]:
    row = _local_row(conn, session)
    controller_id = row.get("controller_session") or row["id"]
    payload = {"guess": int(bit)}
    if _inproc():
        from . import game_controller

        result = game_controller.STATE.guess(str(controller_id), payload)
    else:
        result = _post(f"/sessions/{controller_id}/guess", payload)
    conn.execute(
        "UPDATE game_sessions SET status=?, wins=?, result_json=?, finished_at=? WHERE id=?",
        (
            result.get("status"), int(result.get("wins") or 0),
            json.dumps(result.get("result") or {}, ensure_ascii=False),
            utcnow() if result.get("status") != "open" else None, row["id"],
        ),
    )
    conn.commit()
    result["id"] = row["id"]
    result.update({
        "game_type": row.get("game_type") or "ind-cpa",
        "cipher": row.get("cipher"),
        "rounds": row.get("rounds"),
        "queries_used": row.get("queries_used"),
        "query_budget": row.get("query_budget"),
    })
    return result


def replay(conn, session: Any, trials: int = 3, samples: Optional[int] = None,
           seed: Optional[int] = None) -> Dict[str, Any]:
    """Replay a differential submission on fresh independent keys."""
    row = _local_row(conn, session)
    if row.get("game_type") != "differential":
        raise ValueError("replay currently supports differential sessions only")
    if not row.get("input_diff") or not row.get("output_diff"):
        raise ValueError("session has no submitted differential to replay")
    trials = max(1, min(int(trials), 20))
    outcomes = []
    for i in range(trials):
        new = start(
            conn, game_type="differential", cipher=row["cipher"], rounds=int(row["rounds"]),
            variant=row.get("variant"), key_bits=row.get("key_bits"),
            threshold_log2=row.get("threshold_log2"), query_budget=0,
            samples=samples or int(row.get("samples") or DEFAULT_SAMPLES), trials=1,
        )
        result = submit(
            conn, new["id"], row["input_diff"], row["output_diff"],
            samples=samples, seed=seed, record_evidence=False,
        )
        outcomes.append(bool(result.get("won")))
    wins = sum(1 for item in outcomes if item)
    result = {
        "replay_of": row["id"],
        "trials": trials,
        "wins": wins,
        "win_rate": wins / trials,
        "outcomes": outcomes,
        "note": "Fresh controller keys per trial; only the submitted differential is replayed.",
    }
    try:
        result["evidence_id"] = evidence.record_evidence(
            conn, "game_replay", payload=result
        )
    except Exception:
        pass
    return result


def list_sessions(conn, limit: int = 50, status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM game_sessions"
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_public(dict(r)) for r in query(conn, sql, params)]


def get_session(conn, session: Any) -> Optional[Dict[str, Any]]:
    try:
        return _public(_local_row(conn, session))
    except ValueError:
        return None


def to_markdown(item: Dict[str, Any]) -> str:
    title = {
        "differential": "差分区分器挑战",
        "tkr": "TKR 缩放密钥挑战",
        "ind-cpa": "IND-CPA 猜测游戏",
    }.get(str(item.get("game_type") or "differential"), "安全游戏")
    lines = [
        f"# {title} #{item.get('id') or item.get('session_id')}",
        "",
        f"- 类型：{item.get('game_type') or 'differential'}",
        f"- 算法/轮数：{item.get('cipher')} / {item.get('rounds')}",
        f"- 状态：{item.get('status')}",
        f"- 查询预算：{item.get('queries_used', '-')}/{item.get('query_budget', '-')}",
        f"- 阈值：2^({item.get('threshold_log2')})",
        f"- 样本数：{item.get('samples')}",
    ]
    if item.get("game_type") == "tkr":
        lines.append(f"- 缩放 key bits：{item.get('key_bits')}")
    if item.get("game_type") == "ind-cpa":
        lines.append(f"- trials/wins：{item.get('trial')}/{item.get('wins')} of {item.get('trials')}")
    if item.get("input_diff"):
        lines.extend([
            f"- 输入差分：`{item.get('input_diff')}`",
            f"- 输出差分：`{item.get('output_diff')}`",
            f"- 估计概率：2^({item.get('estimate_log2')})",
            f"- 95% 下界：2^({item.get('ci_low_log2')})",
        ])
    lines.append("")
    lines.append("> 这是本地研究游戏，不是生产安全 oracle；win 不等于完整密钥恢复。")
    return "\n".join(lines)
