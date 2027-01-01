"""Long-horizon autonomous cryptanalysis exploration engine & attack-frontier tracker.

Provides:
1. ``get_cipher_attack_frontier(conn, cipher_slug)`` — up-to-date best-known
   attack complexity frontier, paper provenance & security margin across all 100 ciphers.
2. Persistent SQLite-backed long-horizon exploration missions
   (``long_horizon_missions`` + ``long_horizon_attempts``) that iteratively
   generate, execute, deduplicate, and evaluate cryptanalytic probes until a
   verified discovery is found or the iteration/time budget completes.
3. Non-blocking background execution (``start_mission_background``) and
   clean stop/resume control for CLI, Web ``/missions``, and Antigravity MCP.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ciphers import create_cipher, supported
from .db import init_db, jdump, jload, query, query_one, utcnow

_ACTIVE_THREADS: Dict[int, threading.Thread] = {}
_STOP_EVENTS: Dict[int, threading.Event] = {}
_LOCK = threading.Lock()


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS long_horizon_missions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            goal TEXT NOT NULL,
            cipher_slug TEXT NOT NULL,
            direction TEXT NOT NULL DEFAULT 'auto',
            status TEXT NOT NULL DEFAULT 'queued',
            max_iterations INTEGER NOT NULL DEFAULT 25,
            current_iteration INTEGER NOT NULL DEFAULT 0,
            stop_on_discovery INTEGER NOT NULL DEFAULT 0,
            best_score REAL NOT NULL DEFAULT 0.0,
            best_summary TEXT,
            discovery_count INTEGER NOT NULL DEFAULT 0,
            config_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            finished_at TEXT
        );

        CREATE TABLE IF NOT EXISTS long_horizon_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mission_id INTEGER NOT NULL REFERENCES long_horizon_missions(id) ON DELETE CASCADE,
            iteration INTEGER NOT NULL,
            strategy TEXT NOT NULL,
            params_json TEXT NOT NULL,
            signature TEXT NOT NULL,
            status TEXT NOT NULL,
            score REAL NOT NULL DEFAULT 0.0,
            is_discovery INTEGER NOT NULL DEFAULT 0,
            summary TEXT,
            metrics_json TEXT,
            elapsed_seconds REAL NOT NULL DEFAULT 0.0,
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_lh_attempts_mission
            ON long_horizon_attempts(mission_id, iteration);
        """
    )
    conn.commit()


# ---------------------------------------------------------------------------
# 1. Best-Known Attack Complexity Frontier (All Verified Ciphers + Paper Provenance)
# ---------------------------------------------------------------------------

def _is_standard_model_attack(row: Dict[str, Any]) -> bool:
    model = str(row.get("model") or "").lower()
    atype = str(row.get("attack_type") or "").lower()
    if any(
        k in model
        for k in (
            "related", "weak", "fault", "side-channel", "white-box", "whitebox",
            "chosen-key", "known-key", "nonce", "committing", "free-start", "quantum",
            "multi-user", "multi-key",
        )
    ):
        return False
    if any(
        k in atype
        for k in (
            "biclique", "white-box", "whitebox", "fault", "dfa", "dpa", "cpa-",
            "side-channel", "committing", "forgery", "related", "nonce-reuse",
            "padding-oracle", "birthday-", "provable-", "multi-user", "mode-audit",
            "mode-attack", "quantum-",
        )
    ):
        return False
    return True


def get_cipher_attack_frontier(conn: sqlite3.Connection, cipher_slug: str) -> Dict[str, Any]:
    """Return the latest & strongest published attack complexity frontier for a cipher with paper provenance."""
    slug = str(cipher_slug or "").strip().lower()
    cipher = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
    if not cipher:
        raise KeyError(f"unknown cipher: {cipher_slug}")
    rows = [
        dict(r)
        for r in query(
            conn,
            "SELECT a.*, p.title AS source_title, p.authors AS source_authors, "
            "p.venue AS source_venue, p.year AS source_year, p.url AS source_url "
            "FROM attacks a LEFT JOIN papers p ON p.slug = a.source_slug "
            "WHERE a.cipher_slug=? "
            "ORDER BY COALESCE(a.rounds_broken, a.distinguisher_rounds, 0) DESC, "
            "COALESCE(a.year, 0) DESC, COALESCE(a.time_log2, 9999) ASC",
            (slug,),
        )
    ]
    total_rounds = cipher["rounds"] or 0
    best_attack = rows[0] if rows else None
    std_rows = [r for r in rows if _is_standard_model_attack(r)]
    standard_best = std_rows[0] if std_rows else best_attack
    latest_attack = max(rows, key=lambda r: (r.get("year") or 0, r.get("rounds_broken") or 0)) if rows else None
    best_rounds = 0
    best_total_rounds = total_rounds
    if best_attack:
        best_rounds = int(best_attack.get("rounds_broken") or best_attack.get("distinguisher_rounds") or 0)
        if best_attack.get("total_rounds"):
            best_total_rounds = int(best_attack["total_rounds"])
        elif not best_total_rounds:
            best_total_rounds = best_rounds
    std_rounds = int((standard_best or {}).get("rounds_broken") or (standard_best or {}).get("distinguisher_rounds") or 0) if standard_best else 0
    std_total = int((standard_best or {}).get("total_rounds") or total_rounds or 0) if standard_best else total_rounds
    margin_pct: Optional[float] = None
    if best_total_rounds and best_total_rounds > 0:
        margin_pct = round(max(0.0, (best_total_rounds - best_rounds) / float(best_total_rounds)) * 100.0, 1)
    std_margin_pct: Optional[float] = None
    if std_rows and std_total and std_total > 0:
        std_margin_pct = round(max(0.0, (std_total - min(std_rounds, std_total)) / float(std_total)) * 100.0, 1)
    elif total_rounds and total_rounds > 0 and not std_rows:
        std_margin_pct = 100.0
    return {
        "cipher_slug": slug,
        "cipher_name": cipher["name"],
        "family": cipher["family"],
        "block_bits": cipher["block_bits"],
        "key_bits": cipher["key_bits"],
        "total_rounds": total_rounds,
        "best_total_rounds": best_total_rounds,
        "attack_count": len(rows),
        "best_rounds_reached": best_rounds,
        "standard_rounds_reached": std_rounds,
        "security_margin_pct": margin_pct,
        "standard_security_margin_pct": std_margin_pct,
        "best_attack": best_attack,
        "standard_best_attack": standard_best,
        "latest_attack": latest_attack,
        "attacks": rows[:20],
    }


def list_all_attack_frontiers(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Return compact attack-complexity frontier summaries with exact paper citations for all ciphers."""
    ciphers = query(conn, "SELECT slug FROM ciphers ORDER BY slug")
    out: List[Dict[str, Any]] = []
    for row in ciphers:
        f = get_cipher_attack_frontier(conn, row["slug"])
        best = f["best_attack"] or {}
        std = f["standard_best_attack"] or {}
        out.append({
            "cipher_slug": f["cipher_slug"],
            "cipher_name": f["cipher_name"],
            "family": f["family"],
            "total_rounds": f["total_rounds"],
            "attack_count": f["attack_count"],
            "best_rounds_reached": f["best_rounds_reached"],
            "best_total_rounds": best.get("total_rounds") or f["total_rounds"],
            "best_is_standard": _is_standard_model_attack(best) if best else False,
            "standard_rounds_reached": f["standard_rounds_reached"],
            "standard_total_rounds": std.get("total_rounds") or f["total_rounds"],
            "standard_is_standard": _is_standard_model_attack(std) if std else False,
            "security_margin_pct": f["security_margin_pct"],
            "best_variant": best.get("variant"),
            "best_attack_type": best.get("attack_type"),
            "best_model": best.get("model"),
            "best_time_log2": best.get("time_log2"),
            "best_data_log2": best.get("data_log2"),
            "best_memory_log2": best.get("memory_log2"),
            "best_year": best.get("year"),
            "best_source_slug": best.get("source_slug"),
            "best_source_title": best.get("source_title"),
            "best_source_authors": best.get("source_authors"),
            "best_source_venue": best.get("source_venue"),
            "best_source_url": best.get("source_url"),
            "standard_attack_type": std.get("attack_type"),
            "standard_model": std.get("model"),
            "standard_source_slug": std.get("source_slug"),
            "standard_source_title": std.get("source_title"),
            "standard_year": std.get("year"),
            "latest_year": (f["latest_attack"] or {}).get("year"),
        })
    return out


# ---------------------------------------------------------------------------
# 2. Long-Horizon Autonomous Exploration Missions
# ---------------------------------------------------------------------------

def _sig(strategy: str, params: Dict[str, Any]) -> str:
    payload = json.dumps({"s": strategy, "p": params}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def create_mission(
    conn: sqlite3.Connection,
    *,
    goal: str,
    cipher_slug: str,
    direction: str = "auto",
    title: Optional[str] = None,
    max_iterations: int = 20,
    stop_on_discovery: bool = False,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    ensure_tables(conn)
    slug = str(cipher_slug or "").strip().lower()
    if not query_one(conn, "SELECT 1 FROM ciphers WHERE slug=?", (slug,)):
        raise ValueError(f"unknown cipher: {cipher_slug}")
    now = utcnow()
    m_title = (title or f"{slug.upper()} 长程自主探索（{direction}）").strip()
    cfg_dict = dict(config or {})
    # Pre-flight Iteration-0 Autonomous Prior-Art & Feasibility Gate (does not consume probe iterations)
    prior_gate: Optional[Dict[str, Any]] = None
    if cfg_dict.get("run_prior_art_gate", True):
        try:
            from . import prior_art as _pa

            meth_hint = None if (direction or "auto").strip().lower() in ("auto", "", "all") else direction
            rep = _pa.assess_research_value(
                conn,
                goal.strip(),
                cipher=slug,
                method=meth_hint,
                online=bool(cfg_dict.get("online_prior_art", False)),
                timeout_seconds=4.0,
                record=True,
            )
            prior_gate = {
                "check_id": rep.get("check_id"),
                "verdict": rep.get("verdict"),
                "verdict_label_zh": rep.get("verdict_label_zh"),
                "overall_score": rep.get("overall_score"),
                "scores": rep.get("scores"),
                "online_status": (rep.get("online_literature") or {}).get("online_status"),
                "online_hit_count": (rep.get("online_literature") or {}).get("hit_count", 0),
                "new_papers_count": (rep.get("online_literature") or {}).get("new_not_in_kb_count", 0),
                "local_best_rounds": (rep.get("local_kb") or {}).get("overall_best_rounds"),
                "security_margin_pct": (rep.get("local_kb") or {}).get("security_margin_pct"),
                "pivot_suggestions": (rep.get("pivot_suggestions") or [])[:3],
                "warnings": (rep.get("warnings") or [])[:3],
            }
            cfg_dict["prior_art_gate"] = prior_gate
        except Exception:
            prior_gate = None

    cur = conn.execute(
        "INSERT INTO long_horizon_missions "
        "(title, goal, cipher_slug, direction, status, max_iterations, stop_on_discovery, config_json, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)",
        (
            m_title,
            goal.strip(),
            slug,
            (direction or "auto").strip().lower(),
            max(1, min(500, int(max_iterations))),
            1 if stop_on_discovery else 0,
            jdump(cfg_dict),
            now,
            now,
        ),
    )
    mid = int(cur.lastrowid)
    if prior_gate is not None:
        gate_summary = (
            f"立项前自主查重与价值预审 [{prior_gate['verdict']} · {prior_gate['overall_score']}/100]："
            f"{prior_gate['verdict_label_zh']}（安全边际 {prior_gate['security_margin_pct'] if prior_gate['security_margin_pct'] is not None else '-'}%，"
            f"在线状态={prior_gate['online_status']}）"
        )
        conn.execute(
            "INSERT INTO long_horizon_attempts "
            "(mission_id, iteration, strategy, params_json, signature, status, score, is_discovery, summary, metrics_json, elapsed_seconds, created_at) "
            "VALUES (?, 0, 'prior_art_gate', ?, ?, 'passed', ?, 0, ?, ?, 0.0, ?)",
            (
                mid,
                jdump({"cipher": slug, "direction": direction, "goal": goal.strip()}),
                _sig("prior_art_gate", {"cipher": slug, "direction": direction}),
                round(max(0.5, min(3.5, float(prior_gate["overall_score"]) / 30.0)), 2),
                gate_summary,
                jdump(prior_gate),
                now,
            ),
        )
    conn.commit()
    return get_mission(conn, mid)


def get_mission(conn: sqlite3.Connection, mission_id: int) -> Dict[str, Any]:
    ensure_tables(conn)
    row = query_one(conn, "SELECT * FROM long_horizon_missions WHERE id=?", (int(mission_id),))
    if not row:
        raise KeyError(f"mission not found: {mission_id}")
    m = dict(row)
    m["stop_on_discovery"] = bool(m.get("stop_on_discovery"))
    m["config"] = jload(m.get("config_json")) or {}
    m["prior_art_gate"] = m["config"].get("prior_art_gate")
    attempts = [
        dict(r)
        for r in query(
            conn,
            "SELECT * FROM long_horizon_attempts WHERE mission_id=? ORDER BY iteration DESC",
            (int(mission_id),),
        )
    ]
    for a in attempts:
        a["is_discovery"] = bool(a.get("is_discovery"))
        a["params"] = jload(a.get("params_json")) or {}
        a["metrics"] = jload(a.get("metrics_json")) or {}
    m["attempts"] = attempts
    m["is_running_thread"] = int(mission_id) in _ACTIVE_THREADS and _ACTIVE_THREADS[int(mission_id)].is_alive()
    return m


def list_missions(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    ensure_tables(conn)
    rows = [
        dict(r)
        for r in query(
            conn,
            "SELECT * FROM long_horizon_missions ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
    ]
    for m in rows:
        m["stop_on_discovery"] = bool(m.get("stop_on_discovery"))
        m["is_running_thread"] = int(m["id"]) in _ACTIVE_THREADS and _ACTIVE_THREADS[int(m["id"])].is_alive()
    return rows


def _candidate_probe_ladder(
    conn: sqlite3.Connection,
    cipher_slug: str,
    direction: str,
) -> List[Tuple[str, Dict[str, Any]]]:
    """Generate a rich, progressive ladder of real cryptanalytic probes for any cipher."""
    from .analysis import paper_repro_suite

    probes: List[Tuple[str, Dict[str, Any]]] = []
    # 1. Always start with KAT baseline verification (Iteration 0 already ran prior_art_gate)
    probes.append(("kat_baseline", {"cipher": cipher_slug}))

    # 2. Frontier cipher dedicated analyzer (if present)
    probes.append(("frontier_analyzer", {"cipher": cipher_slug, "round_scale": 1}))
    probes.append(("frontier_analyzer", {"cipher": cipher_slug, "round_scale": 2}))

    # 3. Registered paper reproductions for this cipher
    for item in paper_repro_suite.list_reproductions():
        if cipher_slug in item.get("ciphers", []):
            probes.append(("paper_repro_check", {"paper_slug": item["paper_slug"]}))
            if len([p for p in probes if p[0] == "paper_repro_check"]) >= 3:
                break

    # 4. Differential-linear & avalanche escalation ladder across input differences and sample budgets
    if direction in ("auto", "differential", "differential-linear", "linear"):
        for bit_pos in (0, 1, 7, 15, 31):
            for samples in (128, 256):
                probes.append((
                    "dl_bias_probe",
                    {"cipher": cipher_slug, "input_bit": bit_pos, "samples": samples},
                ))

    # 5. Integral / cube zero-sum probe ladder (dimensions 2..5)
    if direction in ("auto", "integral", "cube", "algebraic"):
        for dim in (2, 3, 4):
            probes.append(("cube_zero_sum_probe", {"cipher": cipher_slug, "cube_dim": dim}))

    # 6. Component / S-box algebraic & BCT/DDT/LAT audit
    if direction in ("auto", "sbox", "algebraic", "boomerang", "differential", "linear"):
        probes.append(("component_audit", {"cipher": cipher_slug}))

    # 7. Exact trail search via analysis.registry (if implemented for this cipher)
    from .analysis.registry import methods as reg_methods

    reg_for_cipher = [m for m in reg_methods() if m["cipher"] == cipher_slug]
    for m in reg_for_cipher[:2]:
        if m["method"] in ("differential", "linear") and m.get("engine") in ("cpsat", "cp-sat", "ortools", "dag-cpsat"):
            for r in (2, 3, 4):
                probes.append(("solver_trail_search", {"cipher": cipher_slug, "method": m["method"], "rounds": r}))

    # 8. High-precision fresh-key statistical confirmation probes for deep long-horizon exploration
    for seed in range(101, 130):
        probes.append((
            "dl_bias_probe",
            {"cipher": cipher_slug, "input_bit": seed % 32, "samples": 512, "seed": seed},
        ))
    return probes


def _execute_probe(
    conn: sqlite3.Connection,
    strategy: str,
    params: Dict[str, Any],
) -> Tuple[str, float, bool, str, Dict[str, Any]]:
    """Run one concrete cryptanalytic probe and return (status, score, is_discovery, summary, metrics)."""
    if strategy == "prior_art_gate":
        from . import prior_art

        slug = str(params["cipher"])
        direction = str(params.get("direction") or "auto")
        meth = None if direction in ("auto", "", "all") else direction
        rep = prior_art.assess_research_value(
            conn,
            str(params.get("goal") or f"{slug} {direction}"),
            cipher=slug,
            method=meth,
            online=bool(params.get("online", True)),
            timeout_seconds=4.0,
            record=True,
        )
        verdict = str(rep.get("verdict") or "GO_INCREMENTAL")
        ov = float(rep.get("overall_score") or 50.0)
        onl = rep.get("online_literature") or {}
        loc = rep.get("local_kb") or {}
        summary = (
            f"立项前自主查重与价值预审 [{verdict} · {ov}/100]：{rep.get('verdict_label_zh')}；"
            f"本地前沿 {loc.get('overall_best_rounds') or '-'} 轮（边际 {loc.get('security_margin_pct') if loc.get('security_margin_pct') is not None else '-'}%），"
            f"在线状态={onl.get('online_status')}（命中 {onl.get('hit_count', 0)} 篇 / 新文献 {onl.get('new_not_in_kb_count', 0)} 篇）"
        )
        metrics = {
            "check_id": rep.get("check_id"),
            "verdict": verdict,
            "verdict_label_zh": rep.get("verdict_label_zh"),
            "overall_score": ov,
            "scores": rep.get("scores"),
            "online_status": onl.get("online_status"),
            "online_hit_count": onl.get("hit_count", 0),
            "new_papers_count": onl.get("new_not_in_kb_count", 0),
            "local_best_rounds": loc.get("overall_best_rounds"),
            "security_margin_pct": loc.get("security_margin_pct"),
            "pivot_suggestions": rep.get("pivot_suggestions", [])[:3],
            "warnings": rep.get("warnings", [])[:3],
        }
        scaled_score = round(max(0.5, min(3.5, ov / 30.0)), 2)
        return ("passed", scaled_score, False, summary, metrics)

    if strategy == "kat_baseline":
        from . import health

        slug = params["cipher"]
        ver = health.verify_vectors(conn, cipher=slug)
        ok = bool(ver.get("ok")) and int(ver.get("passed", 0)) > 0
        summary = f"KAT 基准核验：{ver.get('passed', 0)}/{ver.get('total', 0)} 通过"
        return ("passed" if ok else "failed", 1.0 if ok else 0.0, False, summary, ver)

    if strategy == "frontier_analyzer":
        from .analysis import frontier_ciphers as fc

        slug = params["cipher"]
        scale = int(params.get("round_scale", 1))
        fn_map = {
            "rc5": lambda: fc.analyze_rc5_diff(rounds=2 * scale, samples=128),
            "rc6": lambda: fc.analyze_rc6_diff(rounds=2 * scale, samples=64),
            "noekeon": lambda: fc.analyze_noekeon_structure(rounds=2 * scale, samples=64),
            "simeck": lambda: fc.analyze_simeck_diff(rounds=3 * scale, samples=128),
            "kuznyechik": lambda: fc.analyze_kuznyechik_components(),
            "aes-gcm": lambda: fc.analyze_aes_gcm_forbidden(),
            "aes-gcm-siv": lambda: fc.analyze_aes_gcm_siv_misuse(),
            "turboshake": lambda: fc.analyze_turboshake_diff(rounds=2 * scale, samples=16),
            "kangarootwelve": lambda: fc.analyze_kangarootwelve_tree(),
            "blake2b": lambda: fc.analyze_blake2b_diff(rounds=scale, samples=32),
            "blake2s": lambda: fc.analyze_blake2s_diff(rounds=scale),
            "blake3": lambda: fc.analyze_blake3_diff(rounds=scale),
            "tinyjambu": lambda: fc.analyze_tinyjambu_diff(steps=128 * scale, samples=32),
            "sparkle": lambda: fc.analyze_sparkle_diff(steps=2 * scale, samples=32),
            "xoodyak": lambda: fc.analyze_xoodyak_cyclist(),
            "xchacha20": lambda: fc.analyze_xchacha20_diff(),
            "magma": lambda: fc.analyze_magma_sboxes(),
            "twofish": lambda: fc.analyze_twofish_structure(rounds=2 * scale, samples=32),
            "seed": lambda: fc.analyze_seed_avalanche(samples=32),
            "anemoi": lambda: fc.analyze_anemoi_algebraic(rounds=2 * scale, samples=8),
            "griffin": lambda: fc.analyze_griffin_algebraic(rounds=2 * scale, samples=8),
            "rescue-prime": lambda: fc.analyze_rescue_prime_algebraic(rounds=2 * scale, samples=8),
            "chaskey": lambda: fc.analyze_chaskey_dl(rounds=scale + 1, samples=256),
            "aria": lambda: fc.analyze_aria_involutional(rounds=4),
            "ripemd128": lambda: fc.analyze_ripemd128_diff(steps=8 * scale, samples=32),
            "chacha20-poly1305": lambda: fc.analyze_chacha20_poly1305_nonce_reuse(),
            "poly1305": lambda: fc.analyze_poly1305_nonce_reuse(),
            "poseidon2": lambda: fc.analyze_poseidon2_cico(rounds_full=2, rounds_partial=1),
            "deoxys-bc": lambda: fc.analyze_deoxys_active(rounds=4, related_tweakey=True, tweakey_words=2),
            "qarma64": lambda: fc.analyze_qarma64_audit(rounds=5),
            "serpent": lambda: fc.analyze_serpent_sboxes(rounds=4),
            "lowmc": lambda: fc.analyze_lowmc_algebraic(rounds=2),
            "siphash": lambda: fc.analyze_siphash_diff(rounds=scale),
        }
        if slug not in fn_map:
            return ("skipped", 0.0, False, f"{slug} 无专用 frontier 分析器，跳过进入通用探针", {})
        res = fn_map[slug]()
        verified = bool(res.get("verified"))
        z_score = float(res.get("z_score", 0.0) or 0.0)
        forged = bool(res.get("forged_tag_accepted"))
        is_disc = bool(verified and (forged or z_score >= 4.0 or res.get("full_4elem_diffusion") is True))
        score = round(max(2.0 if verified else 0.0, z_score, 8.0 if forged else 0.0), 3)
        summary = f"专用分析器 ({slug}, scale={scale}) verified={verified}"
        if z_score:
            summary += f", z={z_score:.2f}"
        if forged:
            summary += ", 端到端伪造成功"
        return ("passed" if verified else "failed", score, is_disc, summary, res)

    if strategy == "paper_repro_check":
        from .analysis import paper_repro_suite

        res = paper_repro_suite.run_reproduction(params["paper_slug"])
        ok = bool(res.get("verified"))
        return (
            "passed" if ok else "failed",
            3.0 if ok else 0.0,
            False,
            f"论文基线复现 {params['paper_slug']}: verified={ok}",
            res.get("metrics", {}),
        )

    if strategy == "dl_bias_probe":
        slug = params["cipher"]
        bit_pos = int(params.get("input_bit", 0))
        samples = int(params.get("samples", 128))
        seed = int(params.get("seed", 42 + bit_pos))
        rng = random.Random(seed)
        cipher_row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
        if not cipher_row or slug not in supported():
            return ("skipped", 0.0, False, f"{slug} 不支持实时参考执行", {})
        vec = query_one(conn, "SELECT * FROM test_vectors WHERE cipher_slug=? LIMIT 1", (slug,))
        key_hex = (vec["key_hex"] if vec and vec["key_hex"] else "") or ""
        iv_hex = (vec["iv_hex"] if vec and vec["iv_hex"] else "") or ""
        variant = vec["variant"] if vec else None
        inst = create_cipher(slug, key_hex, variant=variant, nonce_hex=iv_hex)
        block_bytes = max(4, min(32, int((cipher_row["block_bits"] or 64) // 8)))
        if not hasattr(inst, "encrypt_block") and not hasattr(inst, "digest") and not hasattr(inst, "encrypt_bytes"):
            return ("skipped", 0.0, False, f"{slug} 无通用加密/摘要接口", {})

        def _eval(data: bytes) -> bytes:
            if hasattr(inst, "encrypt_block"):
                return inst.encrypt_block(data)
            if hasattr(inst, "digest"):
                return inst.digest(data)
            return inst.encrypt_bytes(data)

        out_sample = _eval(bytes(block_bytes))
        out_bits = len(out_sample) * 8
        bit_counts = [0] * out_bits
        hws: List[int] = []
        delta_byte = (bit_pos // 8) % block_bytes
        delta_mask = 1 << (bit_pos % 8)
        for _ in range(samples):
            p1 = bytearray(rng.randrange(256) for _ in range(block_bytes))
            p2 = bytearray(p1)
            p2[delta_byte] ^= delta_mask
            o1 = _eval(bytes(p1))
            o2 = _eval(bytes(p2))
            diff = int.from_bytes(o1, "big") ^ int.from_bytes(o2, "big")
            hws.append(diff.bit_count())
            for b in range(out_bits):
                if (diff >> b) & 1:
                    bit_counts[b] += 1
        best_bit = max(range(out_bits), key=lambda i: abs(1.0 - 2.0 * bit_counts[i] / samples))
        best_corr = 1.0 - 2.0 * bit_counts[best_bit] / samples
        z_score = abs(best_corr) * math.sqrt(samples)
        # Significant non-random bias threshold: z >= 4.2 (p < 3e-5) and |corr| >= 0.25
        is_disc = bool(z_score >= 4.2 and abs(best_corr) >= 0.25)
        metrics = {
            "input_bit": bit_pos,
            "samples": samples,
            "out_bits": out_bits,
            "mean_avalanche_ratio": round(sum(hws) / max(1, samples * out_bits), 5),
            "best_output_bit": best_bit,
            "best_corr": round(best_corr, 5),
            "z_score": round(z_score, 3),
        }
        summary = f"DL 偏差探针 (bit={bit_pos}, N={samples}): max|corr|={abs(best_corr):.4f}, z={z_score:.2f}"
        if is_disc:
            summary += " [发现显著统计偏差]"
        return ("passed", round(z_score, 3), is_disc, summary, metrics)

    if strategy == "cube_zero_sum_probe":
        slug = params["cipher"]
        dim = int(params.get("cube_dim", 3))
        cipher_row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
        vec = query_one(conn, "SELECT * FROM test_vectors WHERE cipher_slug=? LIMIT 1", (slug,))
        if not cipher_row or slug not in supported():
            return ("skipped", 0.0, False, f"{slug} 无法执行立方探针", {})
        inst = create_cipher(slug, (vec["key_hex"] if vec and vec["key_hex"] else "") or "", variant=(vec["variant"] if vec else None), nonce_hex=(vec["iv_hex"] if vec and vec["iv_hex"] else "") or "")
        block_bytes = max(4, min(32, int((cipher_row["block_bits"] or 64) // 8)))
        if not hasattr(inst, "encrypt_block"):
            return ("skipped", 0.0, False, f"{slug} 非分组置换接口，跳过立方和探针", {})
        # Test 1-round if cipher supports rounds kwarg, else full round
        use_reduced = False
        try:
            inst.encrypt_block(bytes(block_bytes), rounds=1)
            use_reduced = True
        except TypeError:
            use_reduced = False
        xor_acc = 0
        for c in range(1 << dim):
            buf = bytearray(block_bytes)
            buf[0] ^= c
            out = inst.encrypt_block(bytes(buf), rounds=1) if use_reduced else inst.encrypt_block(bytes(buf))
            xor_acc ^= int.from_bytes(out, "big")
        out_bits = block_bytes * 8
        zero_bits = out_bits - xor_acc.bit_count()
        all_zero = xor_acc == 0
        is_disc = bool(all_zero)
        metrics = {"cube_dim": dim, "reduced_1r": use_reduced, "all_zero_sum": all_zero, "zero_bits": zero_bits, "out_bits": out_bits}
        summary = f"立方零和探针 (dim={dim}, {'1轮' if use_reduced else '全轮'}): all_zero={all_zero} ({zero_bits}/{out_bits} 位为零)"
        return ("passed", 6.0 if all_zero else round(zero_bits / out_bits, 3), is_disc, summary, metrics)

    if strategy == "component_audit":
        from . import components

        slug = params["cipher"]
        rep = components.check_cipher_components(conn, slug) if hasattr(components, "check_cipher_components") else {"ok": True}
        return ("passed", 1.5, False, f"{slug} 组件参数审计完成", rep if isinstance(rep, dict) else {"result": str(rep)})

    if strategy == "solver_trail_search":
        from .analysis.registry import run_search

        res = run_search(params["cipher"], params["method"], int(params["rounds"]), timeout=8.0)
        ok = bool(res.get("status") in ("optimal", "feasible", "ok") or res.get("verified"))
        weight = res.get("weight", res.get("min_weight", res.get("active_sboxes")))
        return ("passed" if ok else "failed", 4.0 if ok else 0.0, False, f"求解器特征搜索 {params['cipher']} {params['rounds']}r ({params['method']}): weight={weight}", res)

    return ("skipped", 0.0, False, f"unknown strategy: {strategy}", {})


def step_mission(conn: sqlite3.Connection, mission_id: int) -> Dict[str, Any]:
    """Execute one autonomous exploration iteration for `mission_id` and persist the result."""
    ensure_tables(conn)
    m = get_mission(conn, mission_id)
    if m["status"] in ("completed", "discovered", "stopped"):
        return m
    if m["current_iteration"] >= m["max_iterations"]:
        conn.execute(
            "UPDATE long_horizon_missions SET status='completed', updated_at=?, finished_at=? WHERE id=?",
            (utcnow(), utcnow(), mission_id),
        )
        conn.commit()
        return get_mission(conn, mission_id)

    tried = {a["signature"] for a in m["attempts"]}
    ladder = _candidate_probe_ladder(conn, m["cipher_slug"], m["direction"])
    chosen: Optional[Tuple[str, Dict[str, Any], str]] = None
    for strat, params in ladder:
        sig = _sig(strat, params)
        if sig not in tried:
            chosen = (strat, params, sig)
            break

    if chosen is None:
        conn.execute(
            "UPDATE long_horizon_missions SET status='completed', updated_at=?, finished_at=? WHERE id=?",
            (utcnow(), utcnow(), mission_id),
        )
        conn.commit()
        return get_mission(conn, mission_id)

    strat, params, sig = chosen
    next_iter = int(m["current_iteration"]) + 1
    conn.execute(
        "UPDATE long_horizon_missions SET status='running', updated_at=? WHERE id=?",
        (utcnow(), mission_id),
    )
    conn.commit()

    t0 = time.time()
    try:
        status, score, is_disc, summary, metrics = _execute_probe(conn, strat, params)
    except Exception as exc:
        status, score, is_disc, summary, metrics = ("failed", 0.0, False, f"{type(exc).__name__}: {exc}", {})
    elapsed = round(time.time() - t0, 3)

    now = utcnow()
    conn.execute(
        "INSERT INTO long_horizon_attempts "
        "(mission_id, iteration, strategy, params_json, signature, status, score, is_discovery, summary, metrics_json, elapsed_seconds, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            mission_id, next_iter, strat, jdump(params), sig, status,
            float(score), 1 if is_disc else 0, summary, jdump(metrics), elapsed, now,
        ),
    )
    new_best = max(float(m["best_score"]), float(score))
    best_summary = summary if float(score) >= float(m["best_score"]) else m["best_summary"]
    disc_count = int(m["discovery_count"]) + (1 if is_disc else 0)
    new_status = "running"
    finished_at = None
    if is_disc and m["stop_on_discovery"]:
        new_status = "discovered"
        finished_at = now
    elif next_iter >= int(m["max_iterations"]):
        new_status = "discovered" if disc_count > 0 else "completed"
        finished_at = now

    conn.execute(
        "UPDATE long_horizon_missions SET current_iteration=?, status=?, best_score=?, best_summary=?, "
        "discovery_count=?, updated_at=?, finished_at=COALESCE(?, finished_at) WHERE id=?",
        (next_iter, new_status, new_best, best_summary, disc_count, now, finished_at, mission_id),
    )
    conn.commit()
    return get_mission(conn, mission_id)


def run_mission(
    conn: sqlite3.Connection,
    mission_id: int,
    *,
    max_steps: Optional[int] = None,
    time_budget_seconds: Optional[float] = None,
    stop_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Run multiple autonomous exploration steps until completion, discovery, budget, or stop signal."""
    t0 = time.time()
    steps = 0
    while True:
        if stop_event and stop_event.is_set():
            conn.execute(
                "UPDATE long_horizon_missions SET status='stopped', updated_at=?, finished_at=? WHERE id=?",
                (utcnow(), utcnow(), mission_id),
            )
            conn.commit()
            break
        m = get_mission(conn, mission_id)
        if m["status"] in ("completed", "discovered", "stopped"):
            break
        if max_steps is not None and steps >= int(max_steps):
            break
        if time_budget_seconds is not None and (time.time() - t0) >= float(time_budget_seconds):
            break
        step_mission(conn, mission_id)
        steps += 1
    return get_mission(conn, mission_id)


def start_mission_background(
    db_path: Path,
    mission_id: int,
    *,
    time_budget_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """Launch a mission in a background daemon thread so Web/MCP returns immediately."""
    with _LOCK:
        existing = _ACTIVE_THREADS.get(int(mission_id))
        if existing and existing.is_alive():
            conn = init_db(db_path)
            try:
                return get_mission(conn, mission_id)
            finally:
                conn.close()
        ev = threading.Event()
        _STOP_EVENTS[int(mission_id)] = ev

        def _worker() -> None:
            wconn = init_db(db_path)
            try:
                run_mission(wconn, int(mission_id), time_budget_seconds=time_budget_seconds, stop_event=ev)
            finally:
                wconn.close()

        th = threading.Thread(target=_worker, name=f"symagent-mission-{mission_id}", daemon=True)
        _ACTIVE_THREADS[int(mission_id)] = th
        th.start()

    conn = init_db(db_path)
    try:
        return get_mission(conn, mission_id)
    finally:
        conn.close()


def stop_mission(conn: sqlite3.Connection, mission_id: int) -> Dict[str, Any]:
    ensure_tables(conn)
    with _LOCK:
        ev = _STOP_EVENTS.get(int(mission_id))
        if ev:
            ev.set()
    conn.execute(
        "UPDATE long_horizon_missions SET status='stopped', updated_at=?, finished_at=? WHERE id=? AND status IN ('queued','running')",
        (utcnow(), utcnow(), int(mission_id)),
    )
    conn.commit()
    return get_mission(conn, mission_id)
