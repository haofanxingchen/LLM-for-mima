from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import DATA_DIR, load_config
from .. import evidence, health
from ..db import jdump, jload, query, query_one, utcnow
from ..analysis import present_diff
from ..analysis.registry import run_search
from .report import (aes_attack_markdown, aes_blackbox_campaign_markdown,
                     aes_fault_markdown, aes_method_transfer_markdown,
                     aes_retracing_boomerang_markdown, comparison_markdown,
                     experiment_markdown, hull_markdown, sample_markdown)


def _safe_slug(text: str) -> str:
    keep = []
    for ch in text.lower():
        if ch.isalnum() or ch in ("-", "_"):
            keep.append(ch)
        elif ch in (" ", "/", "\\"):
            keep.append("-")
    return "".join(keep).strip("-") or "experiment"


def record_event(conn: sqlite3.Connection, experiment_id: int, role: str, message: str,
                 payload: Optional[Dict[str, Any]] = None) -> None:
    conn.execute(
        "INSERT INTO events (experiment_id, role, message, payload_json) VALUES (?,?,?,?)",
        (experiment_id, role, message, jdump(payload) if payload is not None else None),
    )


def create_experiment(conn: sqlite3.Connection, cipher_slug: str, method: str,
                      max_rounds: int, objective: str = "weight",
                      variant: Optional[str] = None, name: Optional[str] = None,
                      config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    stamp = utcnow().replace(":", "").replace("-", "").replace("+", "")[:15]
    base_slug = _safe_slug(f"{cipher_slug}-{method}-{stamp}")
    slug = base_slug
    suffix = 1
    while query_one(conn, "SELECT 1 FROM experiments WHERE slug=?", (slug,)):
        suffix += 1
        slug = f"{base_slug}-{suffix}"
    label = name or f"{cipher_slug.upper()} {method} characteristic (1..{max_rounds} rounds)"
    conn.execute(
        "INSERT INTO experiments "
        "(slug,name,cipher_slug,variant,method,objective,target_rounds,status,config_json,started_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            slug,
            label,
            cipher_slug,
            variant,
            method,
            objective,
            max_rounds,
            "running",
            jdump(config or {}),
            utcnow(),
        ),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE slug=?", (slug,))
    assert row is not None
    return dict(row)


def _benchmark_comparison(conn: sqlite3.Connection, cipher_slug: str, method: str,
                          ours_rounds: Optional[int], variant: Optional[str] = None) -> Dict[str, Any]:
    sql = (
        "SELECT MAX(COALESCE(rounds_broken, distinguisher_rounds)) AS best, "
        "COUNT(*) AS n FROM attacks WHERE cipher_slug=? AND attack_type=? AND verified=1"
    )
    params: list = [cipher_slug, method]
    if variant:
        sql += " AND variant=?"
        params.append(variant)
    row = query_one(conn, sql, params)
    best_known = row["best"] if row else None
    n = int(row["n"]) if row and row["n"] is not None else 0
    if not n or best_known is None:
        return {
            "best_known_rounds": None,
            "ours_rounds": ours_rounds,
            "verdict": "no_verified_benchmark",
            "note": "基准库中暂无该算法/方法下已核验的公开记录；本次结果先作为平台基线，需人工补录文献后比较。",
        }
    if ours_rounds is None:
        verdict = "no_result"
        note = "本次没有找到可复核的路径。"
    elif ours_rounds > int(best_known):
        verdict = "candidate_new"
        note = "本次搜索轮数超过已核验基准，但差分特征搜索不等于完整密钥恢复，需独立复核并补做攻击复杂度分析。"
    else:
        verdict = "within_benchmark"
        note = "本次结果未超过已核验基准；可作为复现/教学基线。"
    return {
        "best_known_rounds": int(best_known),
        "ours_rounds": ours_rounds,
        "verdict": verdict,
        "note": note,
    }


def run_experiment(conn: sqlite3.Connection, cipher_slug: str, method: str = "differential",
                   max_rounds: int = 4, objective: str = "weight", timeout: float = 30.0,
                   variant: Optional[str] = None, name: Optional[str] = None,
                   verbose: int = 0, engine: str = "auto",
                   config_extra: Optional[Dict[str, Any]] = None,
                   plan_id: Optional[int] = None,
                   deadline: Optional[float] = None) -> Dict[str, Any]:
    cfg = load_config()
    if cipher_slug.lower() == "aes" and method.lower() in (
        "retracing-boomerang", "retracing", "boomerang-5",
    ):
        extra = dict(config_extra or {})
        return run_aes_retracing_boomerang_experiment(
            conn,
            rounds=int(max_rounds),
            seed=int(extra.get("seed", 42)),
            max_base_pairs=int(extra.get("max_base_pairs", 512)),
            max_friend_pairs=int(extra.get("max_friend_pairs", 256)),
            key_hex=extra.get("key_hex"),
            rotation_seeds=extra.get("rotation_seeds"),
            check_plaintext_hex=extra.get("check_plaintext_hex"),
            plan_id=plan_id,
            config_extra=extra,
        )
    if cipher_slug.lower() == "aes" and method.lower() in (
        "blackbox-campaign", "blackbox",
    ):
        extra = dict(config_extra or {})
        return run_aes_blackbox_campaign_experiment(
            conn,
            rounds=int(max_rounds),
            seed=int(extra.get("seed", 0)),
            active_timeout=float(extra.get("active_timeout", 3.0)),
            active_workers=int(extra.get("active_workers", 2)),
            integral_trials=int(extra.get("integral_trials", 2)),
            local_inversion_bits=tuple(extra.get("local_inversion_bits", (8, 12, 16, 20, 24))),
            local_inversion_trials=int(extra.get("local_inversion_trials", 30)),
            plan_id=plan_id,
            config_extra=extra,
        )
    if cipher_slug.lower() == "aes" and method.lower() in (
        "method-transfer", "method-transfer-lab", "transfer-lab",
    ):
        extra = dict(config_extra or {})
        return run_aes_method_transfer_experiment(
            conn,
            rounds=int(max_rounds),
            seed=int(extra.get("seed", 0)),
            cube_dim8=int(extra.get("cube_dim8", 4)),
            cube_dim12=int(extra.get("cube_dim12", 1)),
            cube_dim16=int(extra.get("cube_dim16", 4)),
            cube_dim20=int(extra.get("cube_dim20", 1)),
            structured_cubes=int(extra.get("structured_cubes", 3)),
            yoyo_trials=int(extra.get("yoyo_trials", 12)),
            subspace_samples=int(extra.get("subspace_samples", 64)),
            sat_rounds=tuple(extra.get("sat_rounds", (1, 10))),
            sat_timeout=float(extra.get("sat_timeout", 8.0)),
            sat_partial_tests=tuple(extra.get("sat_partial_tests", (8, 16))),
            plan_id=plan_id,
            config_extra=extra,
        )
    if cipher_slug.lower() == "aes" and method.lower() in ("fault-analysis", "fault", "dfa"):
        extra = dict(config_extra or {})
        return run_aes_fault_experiment(
            conn,
            rounds=int(max_rounds),
            faults_per_byte=int(extra.get("faults_per_byte", 5)),
            seed=int(extra.get("seed", 0)),
            key_hex=extra.get("key_hex"),
            plan_id=plan_id,
            config_extra=extra,
        )
    if cipher_slug.lower() == "aes" and method.lower() in ("integral", "key-recovery"):
        if int(max_rounds) != 4:
            raise ValueError(
                "AES Square integral/key-recovery experiments require max_rounds=4 "
                "(3-full-round distinguisher + final-round key recovery)"
            )
        extra = dict(config_extra or {})
        return run_aes_attack_experiment(
            conn,
            rounds=4,
            sets=int(extra.get("sets", 3)),
            active_byte=int(extra.get("active_byte", 0)),
            seed=int(extra.get("seed", 0)),
            key_hex=extra.get("key_hex"),
            plan_id=plan_id,
            config_extra=extra,
            method=method.lower(),
        )
    if not variant and cipher_slug.lower() == "speck":
        variant = "SPECK32/64"
    if engine in ("auto", "", None):
        if cipher_slug.lower() == "speck":
            engine = "arx-dp-beam"
        elif cipher_slug.lower() in ("simon", "gift", "sm4"):
            engine = "cpsat"
        elif method.lower() == "linear":
            engine = "cpsat"
        elif cipher_slug.lower() == "present":
            engine = "sat"
    config = {"timeout": timeout, "objective": objective, "max_rounds": max_rounds, "engine": engine}
    config.update(config_extra or {})
    exp = create_experiment(
        conn, cipher_slug, method, max_rounds, objective=objective, variant=variant, name=name,
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 f"目标：{cipher_slug} / {method}，轮数 1..{max_rounds}，目标函数={objective}")
    conn.commit()

    best: Optional[Dict[str, Any]] = None
    runs: List[Dict[str, Any]] = []
    stop_reason = ""

    for r in range(1, max_rounds + 1):
        if deadline is not None and time.monotonic() >= deadline:
            stop_reason = "total time budget reached"
            record_event(conn, exp_id, "executor", stop_reason)
            conn.commit()
            break
        round_timeout = timeout
        if deadline is not None:
            round_timeout = max(1.0, min(timeout, deadline - time.monotonic()))
        record_event(conn, exp_id, "executor",
                     f"开始搜索 {r} 轮差分特征（timeout={round_timeout:.1f}s）")
        conn.commit()
        try:
            extra = {"verbose": verbose, "engine": engine}
            if cipher_slug.lower() in ("speck", "simon"):
                extra["variant"] = variant
            result = run_search(cipher_slug, method, r, objective=objective,
                                timeout=round_timeout, **extra)
        except NotImplementedError as exc:
            record_event(conn, exp_id, "executor", str(exc))
            stop_reason = str(exc)
            break
        except Exception as exc:  # pragma: no cover - defensive
            record_event(conn, exp_id, "executor", f"搜索异常：{exc}")
            stop_reason = str(exc)
            break

        status = result.get("status", "error")
        if result.get("trail"):
            if cipher_slug == "present" and method == "linear":
                from ..analysis import present_linear

                verification = present_linear.verify_trail(result["trail"])
            elif cipher_slug == "gift" and method == "linear":
                from ..analysis import gift_linear

                verification = gift_linear.verify_trail(result["trail"])
            elif cipher_slug == "present":
                verification = present_diff.verify_trail(result["trail"])
            elif cipher_slug == "gift":
                from ..analysis import gift_diff

                verification = gift_diff.verify_trail(result["trail"])
            elif cipher_slug == "sm4" and method == "linear":
                verification = result.get("verification") or {
                    "ok": False, "message": "no verification returned by linear model",
                }
            elif cipher_slug == "simon" and method == "linear":
                verification = result.get("verification") or {
                    "ok": False, "message": "no verification returned by linear model",
                }
            elif cipher_slug == "sm4":
                from ..analysis import sm4_diff

                verification = sm4_diff.verify_trail(result["trail"])
            elif cipher_slug == "simon":
                from ..analysis import simon_diff

                verification = simon_diff.verify_trail(result["trail"], int(result.get("word_bits") or 16))
            elif cipher_slug == "speck" and method == "linear":
                verification = result.get("verification") or {
                    "ok": False, "message": "no verification returned by linear model",
                }
            elif cipher_slug == "speck":
                from ..analysis import arx

                verification = arx.verify_speck_trail(result["trail"], int(result.get("word_bits") or 16))
            elif cipher_slug in ("rectangle", "skinny", "led", "midori"):
                from ..analysis import spn_ciphers

                verifier = (
                    spn_ciphers.verify_linear_trail
                    if method == "linear"
                    else spn_ciphers.verify_trail
                )
                verification = verifier(cipher_slug, result["trail"], result.get("rounds"))
            elif cipher_slug == "twine":
                from ..analysis import twine_trail

                verification = twine_trail.verify_trail(
                    method, result["trail"], result.get("rounds")
                )
            elif cipher_slug == "lblock":
                from ..analysis import lblock_trail

                verification = lblock_trail.verify_trail(
                    method, result["trail"], result.get("rounds")
                )
            elif cipher_slug == "aes":
                from ..analysis import aes_active

                verification = aes_active.verify_trail(result["trail"], result.get("rounds"))
            else:
                # New structural models carry their own independent replay /
                # DDT / carry-automaton verification.  Do not discard it just
                # because there is no cipher-specific verifier branch here.
                verification = result.get("verification")
                if not isinstance(verification, dict):
                    verification = {
                        "ok": bool(result.get("verified")),
                        "message": f"self-reported verification for {cipher_slug}",
                    }
            result["verification"] = verification
            result["verified"] = bool(verification.get("ok"))
            if result.get("active_sboxes") is None and result.get("active") is not None:
                result["active_sboxes"] = result["active"]
            if result["verified"]:
                # Independent recomputation is authoritative where available.
                if "probability_log2" in verification:
                    result["probability_log2"] = verification["probability_log2"]
                if "correlation_log2" in verification:
                    result["correlation_log2"] = verification["correlation_log2"]
                if "active_sboxes" in verification:
                    result["active_sboxes"] = verification["active_sboxes"]
                elif "active_and" in verification:
                    result["active_sboxes"] = verification["active_and"]
                best = result
        else:
            result["verification"] = {"ok": False, "message": "no trail returned"}
            result["verified"] = False

        artifact_path = artifact_dir / f"round-{r}.json"
        artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

        cur = conn.execute(
            "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                exp_id,
                r,
                status,
                result.get("probability_log2"),
                jdump(result),
                str(artifact_path),
                result.get("message", ""),
            ),
        )
        run_id = int(cur.lastrowid)
        if result.get("verified"):
            conn.execute(
                "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (exp_id, run_id, "probability_log2", result.get("probability_log2"), "log2", 1,
                 jdump({"active_sboxes": result.get("active_sboxes"), "rounds": r})),
            )
            conn.execute(
                "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (exp_id, run_id, "active_sboxes", result.get("active_sboxes"), "count", 1,
                 jdump({"rounds": r})),
            )
        conn.commit()
        runs.append({"round_index": r, "status": status, "result": result})
        record_event(conn, exp_id, "evaluator",
                     f"{r} 轮：status={status}, active={result.get('active_sboxes')}, "
                     f"log2p={result.get('probability_log2')}, verified={result.get('verified')}")
        conn.commit()

        if status == "timeout":
            stop_reason = f"{r} 轮求解超时，停止继续增加轮数"
            break
        if status == "infeasible":
            # An infeasible round does not imply that larger round counts are
            # infeasible: ciphers such as Grain have usable trails at 1, 3, 8,
            # 11 and 16 clocks but not at every intermediate clock.  Continue
            # the round scan and keep the best feasible result.
            record_event(conn, exp_id, "evaluator",
                         f"{r} 轮 infeasible，继续扫描更大轮数")
            conn.commit()
            continue
        if status not in ("optimal", "feasible", "heuristic"):
            stop_reason = f"{r} 轮返回 {status}，停止"
            break

    if best and not best.get("model_boundary"):
        cipher_row = query_one(conn, "SELECT rounds FROM ciphers WHERE slug=?", (cipher_slug,))
        total_rounds = int(cipher_row["rounds"]) if cipher_row and cipher_row["rounds"] else 0
        try:
            reached = int(best.get("rounds") or 0)
        except (TypeError, ValueError):
            reached = 0
        if total_rounds and reached < total_rounds:
            best["model_boundary"] = f"reduced-round experiment: {reached} of {total_rounds} rounds"
    benchmark = _benchmark_comparison(conn, cipher_slug, method, best.get("rounds") if best else None, variant=variant)
    finished = utcnow()
    attempted_rounds = len(runs)
    if best:
        best["attempted_rounds"] = attempted_rounds
    if best and attempted_rounds >= max_rounds:
        status = "completed"
    elif best:
        status = "partial"
        stop_reason = (stop_reason + "; " if stop_reason else "") + (
            f"only {attempted_rounds}/{max_rounds} rounds completed"
        )
    else:
        status = "no_result"
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, notes=? WHERE id=?",
        (status, finished, jdump(best) if best else None, jdump(benchmark), stop_reason, exp_id),
    )
    conn.commit()

    exp_row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert exp_row is not None
    exp_dict = dict(exp_row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    event_rows = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(experiment_markdown(exp_dict, runs, event_rows), encoding="utf-8")
    conn.execute("UPDATE experiments SET report_path=? WHERE id=?", (str(report_path), exp_id))
    conn.commit()
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = runs
    exp_dict["events"] = event_rows
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_aes_attack_experiment(conn: sqlite3.Connection, rounds: int = 4,
                              sets: int = 3, active_byte: int = 0,
                              seed: int = 0, key_hex: Optional[str] = None,
                              objective: str = "key-recovery",
                              plan_id: Optional[int] = None,
                              config_extra: Optional[Dict[str, Any]] = None,
                              method: str = "integral") -> Dict[str, Any]:
    """Run and record the runnable 4-round AES-128 Square integral attack.

    The experiment records a report, artifact, run row, result metrics and an
    evidence bundle, and clearly marks the boundary as reduced-round AES-128.
    """
    if int(rounds) != 4:
        raise ValueError("run_aes_attack_experiment requires rounds=4")
    method_slug = "key-recovery" if str(method).lower() == "key-recovery" else "integral"
    config: Dict[str, Any] = {
        "rounds": int(rounds),
        "sets": int(sets),
        "active_byte": int(active_byte),
        "seed": int(seed),
        "engine": "square-integral",
        "timeout": None,
        "objective": objective,
        "max_rounds": int(rounds),
        "method_view": method_slug,
    }
    if key_hex:
        config["key_hex"] = str(key_hex)
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "aes", method_slug, int(rounds), objective=objective,
        name=f"AES-128 4-round Square integral key recovery (sets={sets})",
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 "目标：AES-128 4 轮 Square 积分密钥恢复（3 个完整轮 + 末轮省略 MixColumns；非 10 轮完整 AES）")
    conn.commit()
    record_event(conn, exp_id, "executor",
                 f"开始生成 {sets} 个积分集（每个 256 明文，active_byte={active_byte}）并恢复末轮密钥/主密钥")
    conn.commit()
    from ..analysis import aes_integral

    try:
        result = aes_integral.square_attack(
            int(rounds), sets=int(sets), active_byte=int(active_byte),
            key_hex=key_hex, seed=int(seed), method=method_slug,
        )
    except Exception as exc:
        result = {
            "cipher": "aes", "variant": "AES-128", "method": method_slug,
            "attack_type": "integral", "kind": "integral-key-recovery",
            "rounds": int(rounds), "distinguisher_rounds": 3, "total_rounds": 10,
            "status": "error", "verified": False,
            "error": str(exc), "message": str(exc),
            "model_boundary": (
                "AES Square integral key recovery: 4-round reduced AES-128 only; "
                "full 10-round AES-128 is not broken."
            ),
        }
    finished = utcnow()
    artifact_path = artifact_dir / f"round-{int(rounds)}.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    status = "completed" if result.get("verified") and result.get("status") == "recovered" else "no_result"
    best = dict(result)
    best.setdefault("rounds", int(rounds))
    best["attempted_rounds"] = 1
    record_event(conn, exp_id, "evaluator",
                 f"攻击状态={result.get('status')} verified={result.get('verified')} "
                 f"data=2^({result.get('data_log2')}) time_ops={result.get('time_ops')}")
    conn.commit()
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            exp_id, int(rounds), str(result.get("status") or "error"),
            result.get("time_log2"), jdump(result), str(artifact_path),
            result.get("message") or result.get("error") or "",
        ),
    )
    run_id = int(cur.lastrowid)
    if result.get("verified"):
        details = {
            "recovered_key_hex": result.get("recovered_key_hex"),
            "last_round_key_hex": result.get("last_round_key_hex"),
            "model_boundary": result.get("model_boundary"),
            "sets": result.get("sets"),
            "active_byte": result.get("active_byte"),
        }
        for metric, value, unit in (
            ("data_log2", result.get("data_log2"), "log2"),
            ("time_log2", result.get("time_log2"), "log2"),
            ("recovered_key_bytes", len(result.get("recovered_key_hex") or "") // 2, "bytes"),
        ):
            if value is not None:
                conn.execute(
                    "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (exp_id, run_id, metric, float(value), unit, 1, jdump(details)),
                )
    conn.commit()
    benchmark = _benchmark_comparison(
        conn, "aes", "integral" if method_slug == "key-recovery" else method_slug, int(rounds),
    )
    exp_for_report = dict(exp)
    exp_for_report.update({
        "status": status, "finished_at": finished,
        "best_result": best, "best_result_json": jdump(best),
        "benchmark_comparison": benchmark,
    })
    events = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(aes_attack_markdown(exp_for_report, result, events), encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, "
        "report_path=?, notes=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path),
         result.get("error") or "", exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = [{"round_index": int(rounds), "status": result.get("status"), "result": result}]
    exp_dict["events"] = events
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_aes_retracing_boomerang_experiment(
    conn: sqlite3.Connection,
    rounds: int = 5,
    *,
    seed: int = 42,
    max_base_pairs: int = 512,
    max_friend_pairs: int = 256,
    key_hex: Optional[str] = None,
    rotation_seeds: Optional[Any] = None,
    check_plaintext_hex: Optional[str] = None,
    plan_id: Optional[int] = None,
    config_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run and record the 5-round AES-128 retracing-boomerang full key recovery."""
    if int(rounds) != 5:
        raise ValueError("run_aes_retracing_boomerang_experiment requires rounds=5")
    method_slug = "retracing-boomerang"
    config: Dict[str, Any] = {
        "rounds": 5,
        "seed": int(seed),
        "engine": "retracing-boomerang-yoyo",
        "timeout": None,
        "objective": "key-recovery",
        "max_rounds": 5,
        "max_base_pairs": int(max_base_pairs),
        "max_friend_pairs": int(max_friend_pairs),
    }
    if key_hex:
        config["key_hex"] = str(key_hex)
    if rotation_seeds is not None:
        config["rotation_seeds"] = [int(s) for s in rotation_seeds]
    if check_plaintext_hex:
        config["check_plaintext_hex"] = str(check_plaintext_hex)
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "aes", method_slug, 5, objective="key-recovery",
        name="AES-128 5-round retracing boomerang / yoyo full key recovery (public baseline reproduction)",
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 "目标：复现公开 5/10 轮 AES-128 retracing boomerang / yoyo 全密钥恢复（自适应选择明文/密文模型）；"
                 "明确不是 10 轮完整 AES 破解。")
    conn.commit()
    record_event(conn, exp_id, "executor",
                 "运行 5 轮 yoyo 混合交换 + friend pairs + DDT/MITM 恢复四个逆移位列，再列旋转覆盖全 16 字节主密钥。")
    conn.commit()
    from ..analysis import aes_retracing_boomerang

    try:
        result = aes_retracing_boomerang.retracing_boomerang_attack(
            rounds=5, key_hex=key_hex, seed=int(seed),
            max_base_pairs=int(max_base_pairs),
            max_friend_pairs=int(max_friend_pairs),
            rotation_seeds=tuple(rotation_seeds) if rotation_seeds is not None else None,
            check_plaintext_hex=check_plaintext_hex,
        )
        result["verification"] = aes_retracing_boomerang.verify_attack(
            result, expected_key_hex=key_hex,
        )
        result["verified"] = bool(result["verification"].get("ok") and result.get("key_matched", True))
    except Exception as exc:
        result = {
            "cipher": "aes", "variant": "AES-128", "method": method_slug,
            "kind": "reduced-round-key-recovery", "objective": "key-recovery",
            "rounds": 5, "total_rounds": 10, "status": "error",
            "verified": False, "key_matched": False, "recovered_key_hex": None,
            "error": str(exc), "message": str(exc),
            "model_boundary": (
                "5/10 reduced-round AES-128 retracing boomerang; NOT 10-round/full AES."
            ),
            "verification": {"ok": False, "message": str(exc)},
        }
    finished = utcnow()
    artifact_path = artifact_dir / "round-5.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    status = "completed" if result.get("verified") else "no_result"
    best = dict(result)
    best.setdefault("rounds", 5)
    best["attempted_rounds"] = 1
    record_event(
        conn, exp_id, "evaluator",
        f"retracing-boomerang 状态={result.get('status')} verified={result.get('verified')} "
        f"key_matched={result.get('key_matched')} rounds=5/10 observed={result.get('observed_seconds')}s",
    )
    conn.commit()
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            exp_id, 5, str(result.get("status") or "error"),
            None, jdump(result), str(artifact_path),
            result.get("message") or result.get("error") or "",
        ),
    )
    run_id = int(cur.lastrowid)
    if result.get("verified"):
        details = {
            "recovered_key_hex": result.get("recovered_key_hex"),
            "model_boundary": result.get("model_boundary"),
            "attack_source": result.get("attack_source"),
        }
        for metric, value, unit in (
            ("rounds", 5.0, "rounds"),
            ("recovered_key_bytes", 16.0, "bytes"),
            ("data_complexity_log2", result.get("data_complexity_log2"), "log2"),
            ("time_complexity_log2", result.get("time_complexity_log2"), "log2"),
            ("memory_complexity_log2", result.get("memory_complexity_log2"), "log2"),
        ):
            if value is not None:
                conn.execute(
                    "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (exp_id, run_id, metric, float(value), unit, 1, jdump(details)),
                )
    conn.commit()
    benchmark = _benchmark_comparison(conn, "aes", method_slug, 5)
    exp_for_report = dict(exp)
    exp_for_report.update({
        "status": status, "finished_at": finished,
        "best_result": best, "best_result_json": jdump(best),
        "benchmark_comparison": benchmark,
    })
    events = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(
        aes_retracing_boomerang_markdown(exp_for_report, result, events), encoding="utf-8",
    )
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, "
        "report_path=?, notes=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path), None, exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = [{"round_index": 5, "status": result.get("status"), "result": result}]
    exp_dict["events"] = events
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_aes_fault_experiment(conn: sqlite3.Connection, rounds: int = 10,
                             faults_per_byte: int = 5, seed: int = 0,
                             key_hex: Optional[str] = None,
                             plan_id: Optional[int] = None,
                             config_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run and record full 10-round AES-128 DFA under the single-bit fault model."""
    if not 1 <= int(rounds) <= 10:
        raise ValueError("run_aes_fault_experiment requires rounds in 1..10")
    method_slug = "fault-analysis"
    config: Dict[str, Any] = {
        "rounds": int(rounds),
        "faults_per_byte": int(faults_per_byte),
        "seed": int(seed),
        "engine": "single-bit-dfa",
        "timeout": None,
        "objective": "key-recovery",
        "max_rounds": int(rounds),
    }
    if key_hex:
        config["key_hex"] = str(key_hex)
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "aes", method_slug, int(rounds), objective="key-recovery",
        name=f"AES-128 {rounds}-round single-bit fault DFA key recovery (faults/byte={faults_per_byte})",
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 f"目标：AES-128 {rounds} 轮 single-bit DFA（故障注入模型；非黑盒攻击）")
    conn.commit()
    record_event(conn, exp_id, "executor",
                 f"注入每字节 {faults_per_byte} 次末轮输入单比特故障并恢复末轮密钥/主密钥")
    conn.commit()
    from ..analysis import aes_fault

    try:
        result = aes_fault.fault_attack(
            rounds=int(rounds), faults_per_byte=int(faults_per_byte),
            key_hex=key_hex, seed=int(seed),
        )
    except Exception as exc:
        result = {
            "cipher": "aes", "variant": "AES-128", "method": method_slug,
            "kind": "dfa-key-recovery", "objective": "key-recovery",
            "rounds": int(rounds), "total_rounds": 10, "status": "error",
            "verified": False, "error": str(exc), "message": str(exc),
            "model_boundary": (
                "Fault-injection model key recovery only; NOT a black-box break of standard AES."
            ),
        }
    finished = utcnow()
    artifact_path = artifact_dir / f"round-{int(rounds)}.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    status = "completed" if result.get("verified") and result.get("status") == "recovered" else "no_result"
    best = dict(result)
    best.setdefault("rounds", int(rounds))
    best["attempted_rounds"] = 1
    record_event(conn, exp_id, "evaluator",
                 f"DFA 状态={result.get('status')} verified={result.get('verified')} "
                 f"faults={result.get('faults_total')} rounds={rounds}/10")
    conn.commit()
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            exp_id, int(rounds), str(result.get("status") or "error"),
            None, jdump(result), str(artifact_path),
            result.get("message") or result.get("error") or "",
        ),
    )
    run_id = int(cur.lastrowid)
    if result.get("verified"):
        details = {
            "recovered_key_hex": result.get("recovered_key_hex"),
            "last_round_key_hex": result.get("last_round_key_hex"),
            "fault_model": result.get("fault_model"),
            "model_boundary": result.get("model_boundary"),
        }
        for metric, value, unit in (
            ("faults_total", result.get("faults_total"), "faulty_ciphertexts"),
            ("recovered_key_bytes", len(result.get("recovered_key_hex") or "") // 2, "bytes"),
            ("rounds", int(rounds), "rounds"),
        ):
            if value is not None:
                conn.execute(
                    "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (exp_id, run_id, metric, float(value), unit, 1, jdump(details)),
                )
    conn.commit()
    benchmark = _benchmark_comparison(conn, "aes", method_slug, int(rounds))
    exp_for_report = dict(exp)
    exp_for_report.update({
        "status": status, "finished_at": finished,
        "best_result": best, "best_result_json": jdump(best),
        "benchmark_comparison": benchmark,
    })
    events = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(aes_fault_markdown(exp_for_report, result, events), encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, "
        "report_path=?, notes=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path),
         result.get("error") or "", exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = [{"round_index": int(rounds), "status": result.get("status"), "result": result}]
    exp_dict["events"] = events
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_aes_blackbox_campaign_experiment(
    conn: sqlite3.Connection,
    rounds: int = 10,
    *,
    seed: int = 0,
    active_timeout: float = 3.0,
    active_workers: int = 2,
    integral_trials: int = 2,
    local_inversion_bits: tuple = (8, 12, 16, 20, 24),
    local_inversion_trials: int = 30,
    plan_id: Optional[int] = None,
    config_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run and record the black-box 10-round AES-128 method-combination campaign.

    This is a negative-result audit: it explores and records why no practical
    single-key black-box 10-round AES-128 key recovery is found. It does not
    recover a key and must never be presented as a black-box AES break.
    """
    if int(rounds) != 10:
        raise ValueError("run_aes_blackbox_campaign_experiment requires rounds=10")
    method_slug = "blackbox-campaign"
    config: Dict[str, Any] = {
        "rounds": 10,
        "seed": int(seed),
        "engine": "campaign-audit",
        "timeout": float(active_timeout),
        "objective": "key-recovery",
        "max_rounds": 10,
        "active_timeout": float(active_timeout),
        "active_workers": int(active_workers),
        "integral_trials": int(integral_trials),
        "local_inversion_bits": [int(n) for n in local_inversion_bits],
        "local_inversion_trials": int(local_inversion_trials),
    }
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "aes", method_slug, 10, objective="key-recovery",
        name="AES-128 10-round black-box method-combination campaign (negative result; no practical break)",
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 "目标：尝试方法组合，检验标准单密钥黑盒 10 轮 AES-128 是否存在实用密钥恢复；"
                 "不依赖故障注入、相关密钥、侧信道、白盒或特定实现 oracle。")
    conn.commit()
    record_event(conn, exp_id, "executor",
                 "运行 10 轮积分平衡探针、wide-trail CP-SAT 探针、局部反演小规模复现与全 128-bit "
                 "黑盒成本审计；并汇总公开方法组合的复杂度边界。")
    conn.commit()
    from ..analysis import aes_blackbox_campaign

    try:
        result = aes_blackbox_campaign.run_campaign(
            rounds=10,
            seed=int(seed),
            active_timeout=float(active_timeout),
            active_workers=int(active_workers),
            integral_trials=int(integral_trials),
            local_inversion_bits=tuple(int(n) for n in local_inversion_bits),
            local_inversion_trials=int(local_inversion_trials),
        )
    except Exception as exc:
        result = {
            "cipher": "aes", "variant": "AES-128", "method": method_slug,
            "kind": "blackbox-campaign", "objective": "key-recovery",
            "rounds": 10, "total_rounds": 10, "status": "error",
            "verified": False, "practical_blackbox_break": False,
            "blackbox_key_recovered": False, "recovered_key_hex": None,
            "combination_attempts": [], "methods_considered": [],
            "error": str(exc), "message": str(exc),
            "model_boundary": (
                "Single-key black-box AES-128 campaign error; no practical break found; "
                "no key recovered; not a break."
            ),
        }
    finished = utcnow()
    artifact_path = artifact_dir / "campaign.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    status = "completed" if result.get("verified") else "no_result"
    best = dict(result)
    best.setdefault("rounds", 10)
    best["attempted_rounds"] = 1
    combos = result.get("combination_attempts") or []
    probes = result.get("local_probes") or {}
    active_probe = probes.get("wide_trail") or {}
    integral_probe = probes.get("full_round_integral") or {}
    record_event(
        conn, exp_id, "evaluator",
        f"探索状态={result.get('status')} verified={result.get('verified')} "
        f"practical_blackbox_break={result.get('practical_blackbox_break')} "
        f"combinations={len(combos)} active_sboxes={active_probe.get('active_sboxes')} "
        f"balanced_bytes={integral_probe.get('balanced_bytes_count')}",
    )
    conn.commit()
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            exp_id, 10, str(result.get("status") or "error"),
            None, jdump(result), str(artifact_path),
            result.get("conclusion") or result.get("error") or "",
        ),
    )
    run_id = int(cur.lastrowid)
    if result.get("verified"):
        details = {
            "model_boundary": result.get("model_boundary"),
            "practical_blackbox_break": result.get("practical_blackbox_break"),
            "best_known_blackbox": result.get("best_known_blackbox"),
        }
        best_known = result.get("best_known_blackbox") or {}
        for metric, value, unit in (
            ("practical_blackbox_break", 0.0, "boolean"),
            ("methods_considered", float(len(result.get("methods_considered") or [])), "methods"),
            ("combination_attempts", float(len(combos)), "combinations"),
            ("best_known_time_log2", best_known.get("time_log2"), "log2"),
            ("best_known_data_log2", best_known.get("data_log2"), "log2"),
            ("active_sboxes_10_round", active_probe.get("active_sboxes"), "sboxes"),
            ("integral_balanced_bytes_10_round", integral_probe.get("balanced_bytes_count"), "bytes"),
        ):
            if value is not None:
                conn.execute(
                    "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (exp_id, run_id, metric, float(value), unit, 1, jdump(details)),
                )
    conn.commit()
    benchmark = _benchmark_comparison(conn, "aes", method_slug, 10)
    exp_for_report = dict(exp)
    exp_for_report.update({
        "status": status, "finished_at": finished,
        "best_result": best, "best_result_json": jdump(best),
        "benchmark_comparison": benchmark,
    })
    events = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(
        aes_blackbox_campaign_markdown(exp_for_report, result, events), encoding="utf-8",
    )
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, "
        "report_path=?, notes=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path),
         None, exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = [{"round_index": 10, "status": result.get("status"), "result": result}]
    exp_dict["events"] = events
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_aes_method_transfer_experiment(
    conn: sqlite3.Connection,
    rounds: int = 10,
    *,
    seed: int = 0,
    cube_dim8: int = 4,
    cube_dim12: int = 1,
    cube_dim16: int = 4,
    cube_dim20: int = 1,
    structured_cubes: int = 3,
    yoyo_trials: int = 12,
    subspace_samples: int = 64,
    sat_rounds: tuple = (1, 10),
    sat_timeout: float = 8.0,
    sat_partial_tests: tuple = (8, 16),
    plan_id: Optional[int] = None,
    config_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run and record the cross-cipher method-transfer lab (negative result)."""
    if int(rounds) != 10:
        raise ValueError("run_aes_method_transfer_experiment requires rounds=10")
    method_slug = "method-transfer"
    config: Dict[str, Any] = {
        "rounds": 10,
        "seed": int(seed),
        "engine": "transfer-lab",
        "timeout": float(sat_timeout),
        "objective": "key-recovery",
        "max_rounds": 10,
        "cube_dim8": int(cube_dim8),
        "cube_dim12": int(cube_dim12),
        "cube_dim16": int(cube_dim16),
        "cube_dim20": int(cube_dim20),
        "structured_cubes": int(structured_cubes),
        "yoyo_trials": int(yoyo_trials),
        "subspace_samples": int(subspace_samples),
        "sat_rounds": [int(r) for r in sat_rounds],
        "sat_timeout": float(sat_timeout),
        "sat_partial_tests": [int(n) for n in sat_partial_tests],
    }
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "aes", method_slug, 10, objective="key-recovery",
        name="AES-128 cross-cipher method-transfer lab (cube/yoyo/subspace/MITM/SAT; negative result)",
        config=config,
    )
    exp_id = int(exp["id"])
    artifact_dir = DATA_DIR / "artifacts" / exp["slug"]
    artifact_dir.mkdir(parents=True, exist_ok=True)
    record_event(conn, exp_id, "planner",
                 "目标：把流密码 cube/高阶差分、Skipjack/SPN yoyo、子空间轨迹、value-MITM 依赖分析、"
                 "SAT/代数方法迁移到标准单密钥黑盒 10 轮 AES-128，检验是否有效。")
    conn.commit()
    record_event(conn, exp_id, "executor",
                 "运行 3 轮积分对照与 10 轮随机 cube；4/5/10 轮 yoyo 交换；D0→C0→M0 子空间轨迹；"
                 "AES-128 字节依赖/MITM 分裂检查；1 轮与 10 轮 CNF 限时 SAT。")
    conn.commit()
    from ..analysis import aes_method_transfer

    try:
        result = aes_method_transfer.run_transfer_lab(
            rounds=10,
            seed=int(seed),
            cube_dim8=int(cube_dim8),
            cube_dim12=int(cube_dim12),
            cube_dim16=int(cube_dim16),
            cube_dim20=int(cube_dim20),
            structured_cubes=int(structured_cubes),
            yoyo_trials=int(yoyo_trials),
            subspace_samples=int(subspace_samples),
            sat_rounds=tuple(int(r) for r in sat_rounds),
            sat_timeout=float(sat_timeout),
            sat_partial_tests=tuple(int(n) for n in sat_partial_tests),
        )
    except Exception as exc:
        result = {
            "cipher": "aes", "variant": "AES-128", "method": method_slug,
            "kind": "method-transfer", "objective": "key-recovery",
            "rounds": 10, "total_rounds": 10, "status": "error",
            "verified": False, "practical_blackbox_break": False,
            "blackbox_key_recovered": False, "recovered_key_hex": None,
            "probes": {}, "transfer_matrix": [], "hybrid_attempts": [],
            "error": str(exc), "message": str(exc),
            "model_boundary": (
                "Single-key black-box AES-128 method-transfer lab error; no practical "
                "break found; no key recovered; not a break."
            ),
        }
    finished = utcnow()
    artifact_path = artifact_dir / "transfer-lab.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    status = "completed" if result.get("verified") else "no_result"
    best = dict(result)
    best.setdefault("rounds", 10)
    best["attempted_rounds"] = 1
    probes = result.get("probes") or {}
    sat_entries = (probes.get("sat_bounded") or {}).get("entries") or []
    record_event(
        conn, exp_id, "evaluator",
        f"迁移实验状态={result.get('status')} verified={result.get('verified')} "
        f"practical_blackbox_break={result.get('practical_blackbox_break')} "
        f"probes={len(probes)} sat={[(e.get('rounds'), e.get('status')) for e in sat_entries]}",
    )
    conn.commit()
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log) "
        "VALUES (?,?,?,?,?,?,?)",
        (
            exp_id, 10, str(result.get("status") or "error"),
            None, jdump(result), str(artifact_path),
            result.get("conclusion") or result.get("error") or "",
        ),
    )
    run_id = int(cur.lastrowid)
    if result.get("verified"):
        details = {
            "model_boundary": result.get("model_boundary"),
            "practical_blackbox_break": result.get("practical_blackbox_break"),
        }
        for metric, value, unit in (
            ("practical_blackbox_break", 0.0, "boolean"),
            ("transfer_probes", float(len(probes)), "probes"),
            ("hybrid_attempts", float(len(result.get("hybrid_attempts") or [])), "hybrids"),
        ):
            conn.execute(
                "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
                "VALUES (?,?,?,?,?,?,?)",
                (exp_id, run_id, metric, float(value), unit, 1, jdump(details)),
            )
    conn.commit()
    benchmark = _benchmark_comparison(conn, "aes", method_slug, 10)
    exp_for_report = dict(exp)
    exp_for_report.update({
        "status": status, "finished_at": finished,
        "best_result": best, "best_result_json": jdump(best),
        "benchmark_comparison": benchmark,
    })
    events = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp_id,))]
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    report_path.write_text(
        aes_method_transfer_markdown(exp_for_report, result, events), encoding="utf-8",
    )
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, "
        "report_path=?, notes=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path), None, exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["benchmark_comparison"] = benchmark
    exp_dict["report_path"] = str(report_path)
    exp_dict["runs"] = [{"round_index": 10, "status": result.get("status"), "result": result}]
    exp_dict["events"] = events
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_hull_experiment(conn: sqlite3.Connection, cipher_slug: str,
                        method: str = "differential", rounds: int = 4,
                        max_trails: int = 4, timeout: float = 60.0,
                        workers: int = 8,
                        config_extra: Optional[Dict[str, Any]] = None,
                        plan_id: Optional[int] = None,
                        same_weight: bool = False,
                        endpoint_attempts: int = 1,
                        engine: str = "cpsat") -> Dict[str, Any]:
    config = {"timeout": timeout, "max_trails": max_trails, "rounds": rounds,
              "workers": workers, "same_weight": same_weight,
              "endpoint_attempts": endpoint_attempts, "engine": engine}
    config.update(config_extra or {})
    exp = create_experiment(
        conn, cipher_slug, f"{method}-hull", rounds,
        objective="weight",
        config=config,
    )
    exp_id = int(exp["id"])
    estimate_kwargs = {"max_trails": max_trails, "timeout": timeout, "workers": workers}
    hull_mod = None
    if method == "linear" and engine in ("trail-graph", "graph", "cryptagraph") and cipher_slug in ("present", "gift"):
        from ..analysis import trail_graph
        result = trail_graph.analyze(
            cipher_slug, rounds, max_trails=max_trails,
            timeout=timeout, workers=workers, same_weight=bool(same_weight),
        )
    elif method == "linear" and cipher_slug == "simon":
        result = {"ok": False, "message": "SIMON linear hull is not implemented"}
    elif method == "linear":
        estimate_kwargs["same_weight"] = bool(same_weight)
        if cipher_slug == "present":
            from ..analysis import present_linear_hull as hull_mod
        else:
            from ..analysis import gift_linear_hull as hull_mod
    elif cipher_slug == "simon":
        from ..analysis import simon_hull as hull_mod

        estimate_kwargs["word_bits"] = 16
    elif cipher_slug == "sm4":
        from ..analysis import sm4_hull as hull_mod

        estimate_kwargs["same_weight"] = bool(same_weight)
    else:
        estimate_kwargs["same_weight"] = bool(same_weight)
        if cipher_slug == "present":
            from ..analysis import present_hull as hull_mod
        else:
            from ..analysis import gift_hull as hull_mod
    if hull_mod is not None:
        try:
            if endpoint_attempts > 1 and hasattr(hull_mod, "scan_endpoints"):
                result = hull_mod.scan_endpoints(
                    rounds,
                    attempts=endpoint_attempts,
                    max_trails=max_trails,
                    timeout=timeout,
                    workers=workers,
                    same_weight=bool(same_weight),
                )
            else:
                result = hull_mod.estimate(rounds, **estimate_kwargs)
        except Exception as exc:
            result = {"ok": False, "message": str(exc)}
    ok = bool(result.get("ok"))
    trails = result.get("trails") or []
    best = {
        **result,
        "rounds": rounds,
        "cipher": cipher_slug,
        "method": method,
        "status": "completed" if ok else "no_result",
    }
    if method == "linear":
        best["best_log2"] = result.get("best_correlation_log2")
        best["probability_log2"] = result.get("best_correlation_log2")
        best["log2_lower_bound"] = result.get("log2_sum_squares")
        best["gap_log2"] = result.get("gap_sq_vs_best")
        best.setdefault(
            "model_boundary",
            "linear-hull lower bound over CP-SAT-enumerated trails; not a full-cipher distinguisher",
        )
    else:
        best["probability_log2"] = result.get("best_log2")
        best["log2_lower_bound"] = result.get("log2_lower_bound")
        best["gap_log2"] = result.get("gap_log2")
    best["active_sboxes"] = (
        trails[0].get("active_sboxes", trails[0].get("active_and")) if trails else None
    )
    status = "completed" if ok else "no_result"
    finished = utcnow()
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    exp_dict = dict(exp)
    exp_dict.update({"status": status, "finished_at": finished,
                     "best_result_json": jdump(best), "best_result": best})
    report_path.write_text(hull_markdown(exp_dict, best), encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, report_path=? WHERE id=?",
        (status, utcnow(), jdump(best), jdump({}), str(report_path), exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["report_path"] = str(report_path)
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_sample_experiment(conn: sqlite3.Connection, rounds: int, input_diff: str,
                          output_diff: str, samples: int = 1_000_000,
                          batch_size: int = 262_144, device: str = "auto",
                          seed: int = 0,
                          config_extra: Optional[Dict[str, Any]] = None,
                          plan_id: Optional[int] = None) -> Dict[str, Any]:
    """Run and record a fixed-difference Monte Carlo estimate for GIFT-64."""
    config = {
        "samples": samples,
        "batch_size": batch_size,
        "device": device,
        "seed": seed,
        "input_diff": input_diff,
        "output_diff": output_diff,
        "rounds": rounds,
    }
    config.update(config_extra or {})
    exp = create_experiment(
        conn, "gift", "sample", rounds, objective="probability", config=config,
    )
    exp_id = int(exp["id"])
    from ..analysis import gpu_gift

    try:
        result = gpu_gift.estimate(
            rounds,
            int(input_diff, 16),
            int(output_diff, 16),
            samples=samples,
            batch_size=batch_size,
            device=device,
            seed=seed,
        )
    except Exception as exc:
        result = {"ok": False, "message": str(exc)}
    ok = result.get("probability_log2") is not None
    best = {
        **result,
        "rounds": rounds,
        "cipher": "gift",
        "method": "sample",
        "seed": seed,
        "status": "completed" if ok else "no_result",
    }
    finished = utcnow()
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    exp_dict = dict(exp)
    exp_dict.update({
        "status": "completed" if ok else "no_result",
        "finished_at": finished,
        "best_result_json": jdump(best),
        "best_result": best,
    })
    report_path.write_text(sample_markdown(exp_dict, best), encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, report_path=? WHERE id=?",
        ("completed" if ok else "no_result", finished, jdump(best), jdump({}), str(report_path), exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["report_path"] = str(report_path)
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def run_distinguisher_experiment(
    conn: sqlite3.Connection,
    cipher_slug: str,
    method: str = "differential",
    rounds: Optional[int] = None,
    *,
    input_diff: Optional[str] = None,
    output_diff: Optional[str] = None,
    input_mask: Optional[str] = None,
    output_mask: Optional[str] = None,
    variant: Optional[str] = None,
    samples: int = 20000,
    seed: Optional[int] = None,
    key_hex: Optional[str] = None,
    plan_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Run and record a fresh-key statistical distinguisher test.

    This is deliberately a separate experiment method (``differential-stat`` /
    ``linear-stat``) from trail search: it answers "is the model-verified
    trail observable?" rather than "does a trail exist?".
    """
    from .. import distinguisher

    method = method.lower()
    method_slug = f"{method}-stat"
    config = {
        "kind": method_slug,
        "cipher": cipher_slug,
        "variant": variant,
        "rounds": rounds,
        "samples": samples,
        "seed": seed,
        "input_diff": input_diff,
        "output_diff": output_diff,
        "input_mask": input_mask,
        "output_mask": output_mask,
        "key_source": "provided" if key_hex else "derived_from_seed",
    }
    exp = create_experiment(
        conn, cipher_slug, method_slug, int(rounds or 0), objective="statistical",
        variant=variant, config=config,
        name=f"{cipher_slug.upper()} {method} distinguisher statistical test",
    )
    exp_id = int(exp["id"])
    try:
        if method == "differential":
            result = distinguisher.evaluate_differential(
                cipher_slug, input_diff=str(input_diff), output_diff=str(output_diff),
                variant=variant, rounds=rounds, samples=samples, seed=seed,
                key_hex=key_hex,
            )
        elif method == "linear":
            result = distinguisher.evaluate_linear(
                cipher_slug, input_mask=str(input_mask), output_mask=str(output_mask),
                variant=variant, rounds=rounds, samples=samples, seed=seed,
                key_hex=key_hex,
            )
        else:
            raise ValueError("method must be differential or linear")
    except Exception as exc:
        result = {"ok": False, "verdict": "error", "message": str(exc)}

    ok = bool(result.get("ok"))
    confirmed = bool(result.get("confirmed"))
    status = "completed" if ok else "no_result"
    artifact_dir = DATA_DIR / "artifacts" / str(exp["slug"])
    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifact_dir / "distinguisher.json"
    artifact_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    best = {
        **result,
        "rounds": rounds,
        "cipher": cipher_slug,
        "method": method_slug,
        "status": status,
    }
    finished = utcnow()
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    header = (
        f"# {cipher_slug.upper()} {method} 区分器统计复核\n\n"
        f"- 实验：`{exp['slug']}`\n"
        f"- 配置：`{json.dumps(config, ensure_ascii=False)}`\n\n"
    )
    report_path.write_text(header + distinguisher.to_markdown(result), encoding="utf-8")

    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log,created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            exp_id, rounds, status,
            result.get("probability_log2") if method == "differential" else result.get("correlation_log2"),
            jdump(result), str(artifact_path), None, finished,
        ),
    )
    run_id = int(cur.lastrowid)
    for metric, value, unit, verified in (
        ("confirmed", 1.0 if confirmed else 0.0, "bool", 1 if confirmed else 0),
        ("samples", float(samples), "samples", 1),
        ("hits", float(result.get("hits") or 0), "pairs", 1 if ok else 0),
        ("probability_log2", result.get("probability_log2"), "log2", 1 if confirmed else 0),
        ("correlation_log2", result.get("correlation_log2"), "log2", 1 if confirmed else 0),
        ("p_value", result.get("p_value"), "p", 1 if ok else 0),
    ):
        if value is None:
            continue
        conn.execute(
            "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
            "VALUES (?,?,?,?,?,?,?)",
            (exp_id, run_id, metric, float(value), unit, verified, jdump({"verdict": result.get("verdict")})),
        )
    benchmark = _benchmark_comparison(conn, cipher_slug, method, rounds, variant)
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, report_path=? WHERE id=?",
        (status, finished, jdump(best), jdump(benchmark), str(report_path), exp_id),
    )
    conn.commit()
    exp_dict = dict(query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,)))
    exp_dict["best_result"] = best
    exp_dict["benchmark"] = benchmark
    exp_dict["report_path"] = str(report_path)
    evidence.record_experiment_evidence(conn, exp_dict, plan_id=plan_id)
    return exp_dict


def replay_experiment(conn: sqlite3.Connection, ident: str) -> Dict[str, Any]:
    """Re-run an experiment from its stored configuration.

    The replay is a new experiment; the original record is not modified.  Its
    config contains ``replay_of`` so reports and evidence stay traceable.
    """
    original = get_experiment(conn, str(ident))
    if not original:
        raise ValueError(f"experiment not found: {ident}")
    cfg = jload(original.get("config_json"), {}) or {}
    method = str(original.get("method") or "differential")
    rounds = int(original.get("target_rounds") or 1)
    common = {
        "replay_of": int(original["id"]),
        "replay_of_slug": original.get("slug"),
    }
    if method.endswith("-hull") or method in ("hull", "linear-hull"):
        hull_method = "linear" if method.startswith("linear") else "differential"
        return run_hull_experiment(
            conn,
            str(original.get("cipher_slug") or "present"),
            method=hull_method,
            rounds=rounds,
            max_trails=int(cfg.get("max_trails", 4)),
            timeout=float(cfg.get("timeout", 60.0)),
            workers=int(cfg.get("workers", 8)),
            config_extra=common,
        )
    if method == "sample":
        return run_sample_experiment(
            conn,
            rounds=rounds,
            input_diff=str(cfg.get("input_diff") or "0"),
            output_diff=str(cfg.get("output_diff") or "0"),
            samples=int(cfg.get("samples", 1_000_000)),
            batch_size=int(cfg.get("batch_size", 262_144)),
            device=str(cfg.get("device") or "auto"),
            seed=int(cfg.get("seed", 0)),
            config_extra=common,
        )
    if (str(original.get("cipher_slug") or "").lower() == "aes"
            and method in ("integral", "key-recovery")):
        return run_aes_attack_experiment(
            conn,
            rounds=rounds,
            sets=int(cfg.get("sets", 3)),
            active_byte=int(cfg.get("active_byte", 0)),
            seed=int(cfg.get("seed", 0)),
            key_hex=cfg.get("key_hex"),
            method=method,
            config_extra=common,
        )
    if (str(original.get("cipher_slug") or "").lower() == "aes"
            and method in ("fault-analysis", "fault", "dfa")):
        return run_aes_fault_experiment(
            conn,
            rounds=rounds,
            faults_per_byte=int(cfg.get("faults_per_byte", 5)),
            seed=int(cfg.get("seed", 0)),
            key_hex=cfg.get("key_hex"),
            config_extra=common,
        )
    if (str(original.get("cipher_slug") or "").lower() == "aes"
            and method in ("blackbox-campaign", "blackbox")):
        return run_aes_blackbox_campaign_experiment(
            conn,
            rounds=rounds,
            seed=int(cfg.get("seed", 0)),
            active_timeout=float(cfg.get("active_timeout", cfg.get("timeout", 3.0))),
            active_workers=int(cfg.get("active_workers", 2)),
            integral_trials=int(cfg.get("integral_trials", 2)),
            local_inversion_bits=tuple(cfg.get("local_inversion_bits", (8, 12, 16, 20, 24))),
            local_inversion_trials=int(cfg.get("local_inversion_trials", 30)),
            config_extra=common,
        )
    if (str(original.get("cipher_slug") or "").lower() == "aes"
            and method in ("method-transfer", "method-transfer-lab", "transfer-lab")):
        return run_aes_method_transfer_experiment(
            conn,
            rounds=rounds,
            seed=int(cfg.get("seed", 0)),
            cube_dim8=int(cfg.get("cube_dim8", 4)),
            cube_dim12=int(cfg.get("cube_dim12", 1)),
            cube_dim16=int(cfg.get("cube_dim16", 4)),
            cube_dim20=int(cfg.get("cube_dim20", 1)),
            structured_cubes=int(cfg.get("structured_cubes", 3)),
            yoyo_trials=int(cfg.get("yoyo_trials", 12)),
            subspace_samples=int(cfg.get("subspace_samples", 64)),
            sat_rounds=tuple(cfg.get("sat_rounds", (1, 10))),
            sat_timeout=float(cfg.get("sat_timeout", cfg.get("timeout", 8.0))),
            sat_partial_tests=tuple(cfg.get("sat_partial_tests", (8, 16))),
            config_extra=common,
        )
    if (str(original.get("cipher_slug") or "").lower() == "aes"
            and method in ("retracing-boomerang", "retracing", "boomerang-5")):
        return run_aes_retracing_boomerang_experiment(
            conn,
            rounds=rounds,
            seed=int(cfg.get("seed", 42)),
            max_base_pairs=int(cfg.get("max_base_pairs", 512)),
            max_friend_pairs=int(cfg.get("max_friend_pairs", 256)),
            key_hex=cfg.get("key_hex"),
            rotation_seeds=cfg.get("rotation_seeds"),
            check_plaintext_hex=cfg.get("check_plaintext_hex"),
            config_extra=common,
        )
    return run_experiment(
        conn,
        str(original.get("cipher_slug") or "present"),
        method=method,
        max_rounds=rounds,
        objective=str(original.get("objective") or cfg.get("objective") or "weight"),
        timeout=float(cfg.get("timeout", 30.0)),
        variant=original.get("variant"),
        engine=str(cfg.get("engine") or "auto"),
        config_extra=common,
    )


def run_comparison(conn: sqlite3.Connection, cipher_slug: str,
                   method: str = "differential", max_rounds: int = 4,
                   engines: Optional[List[str]] = None, objective: str = "weight",
                   timeout: float = 30.0) -> Dict[str, Any]:
    """Run the same rounds through multiple backends and record failure modes."""
    engines = [e.strip().lower() for e in (engines or ["sat", "cpsat", "milp"]) if e.strip()]
    if not engines:
        raise ValueError("at least one engine is required")
    exp = create_experiment(
        conn, cipher_slug, f"{method}-compare", max_rounds, objective=objective,
        config={"engines": engines, "timeout": timeout, "max_rounds": max_rounds},
    )
    exp_id = int(exp["id"])
    rows: List[Dict[str, Any]] = []
    for r in range(1, max_rounds + 1):
        row: Dict[str, Any] = {"rounds": r}
        for engine in engines:
            try:
                result = run_search(
                    cipher_slug, method, r, objective=objective,
                    timeout=timeout, engine=engine,
                )
                row[engine] = {
                    "status": result.get("status"),
                    "probability_log2": result.get("probability_log2"),
                    "active_sboxes": result.get("active_sboxes"),
                    "seconds": result.get("solve_seconds"),
                }
            except Exception as exc:
                row[engine] = {"status": "error", "message": str(exc)}
        optimal = [row[e] for e in engines if (row.get(e) or {}).get("status") == "optimal"]
        row["agree"] = (
            len(optimal) == len(engines)
            and len({x.get("probability_log2") for x in optimal}) == 1
            and len({x.get("active_sboxes") for x in optimal}) == 1
        )
        rows.append(row)
    all_agree = all(row.get("agree") for row in rows)
    status = "completed" if all_agree else "partial"
    finished = utcnow()
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{exp['slug']}.md"
    exp_dict = dict(exp)
    best = {"engines": engines, "rows": rows, "all_agree": all_agree}
    exp_dict.update({"status": status, "finished_at": finished,
                     "best_result_json": jdump(best), "best_result": best})
    report_path.write_text(comparison_markdown(exp_dict, rows, engines), encoding="utf-8")
    conn.execute(
        "UPDATE experiments SET status=?, finished_at=?, best_result_json=?, benchmark_json=?, report_path=? WHERE id=?",
        (status, finished, jdump(best), jdump({}), str(report_path), exp_id),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert row is not None
    exp_dict = dict(row)
    exp_dict["best_result"] = jload(exp_dict.get("best_result_json"), {})
    exp_dict["report_path"] = str(report_path)
    evidence.record_experiment_evidence(conn, exp_dict)
    return exp_dict


def list_experiments(conn: sqlite3.Connection, limit: int = 50,
                     cipher: Optional[str] = None, method: Optional[str] = None,
                     status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM experiments WHERE 1=1"
    params: list = []
    if cipher:
        sql += " AND cipher_slug=?"
        params.append(cipher)
    if method:
        sql += " AND method=?"
        params.append(method)
    if status:
        sql += " AND status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = query(conn, sql, params)
    out = []
    for row in rows:
        d = dict(row)
        d["best_result"] = jload(d.get("best_result_json"), {})
        d["benchmark_comparison"] = jload(d.get("benchmark_json"), {})
        out.append(d)
    return out


def repair_stale_experiments(conn: sqlite3.Connection, minutes: int = 30) -> Dict[str, Any]:
    """Mark long-running experiments as abandoned after a crash/interrupt."""
    rows = query(
        conn,
        "SELECT id,slug,started_at FROM experiments WHERE status='running' "
        "AND started_at IS NOT NULL AND julianday(started_at) < julianday('now', ?)",
        (f"-{max(1, int(minutes))} minutes",),
    )
    ids = [int(r["id"]) for r in rows]
    if ids:
        placeholders = ",".join("?" for _ in ids)
        conn.execute(
            f"UPDATE experiments SET status='abandoned', finished_at=?, "
            f"notes=COALESCE(notes,'') || ' [stale after {minutes}m]' "
            f"WHERE id IN ({placeholders})",
            [utcnow(), *ids],
        )
        conn.commit()
    return {"repaired": len(ids), "ids": ids, "minutes": minutes}


def _reproduction_fields(best: Dict[str, Any]) -> Dict[str, Any]:
    keys = (
        "rounds", "probability_log2", "active_sboxes", "log2_lower_bound",
        "gap_log2", "trail_count", "input_diff", "output_diff",
        "input_mask", "output_mask", "verified", "recovered_key_hex",
        "last_round_key_hex", "data_log2", "time_log2", "faults_total",
        "faults_per_byte", "practical_blackbox_break", "blackbox_key_recovered",
    )
    return {key: best.get(key) for key in keys if key in best}


def reproduction_check(conn: sqlite3.Connection, ident: str,
                       tolerance: float = 1e-9, strict: bool = False) -> Dict[str, Any]:
    """Replay an experiment and compare its key result fields with the original."""
    original = get_experiment(conn, ident)
    if not original:
        raise ValueError(f"experiment not found: {ident}")
    replay = replay_experiment(conn, ident)
    before = _reproduction_fields(original.get("best_result") or {})
    after = _reproduction_fields(replay.get("best_result") or {})
    comparisons: Dict[str, Any] = {}
    mismatches = []
    informational = []
    trail_only = {"input_diff", "output_diff", "input_mask", "output_mask"}
    for key in sorted(set(before) | set(after)):
        a = before.get(key)
        b = after.get(key)
        if isinstance(a, float) and isinstance(b, float):
            equal = abs(a - b) <= tolerance
        else:
            equal = a == b
        comparisons[key] = {"original": a, "replay": b, "match": equal}
        if not equal:
            if strict or key not in trail_only:
                mismatches.append(key)
            else:
                informational.append(key)
    result = {
        "ok": not mismatches,
        "strict": strict,
        "original_id": original["id"],
        "original_slug": original["slug"],
        "replay_id": replay["id"],
        "replay_slug": replay["slug"],
        "mismatches": mismatches,
        "informational_differences": informational,
        "comparisons": comparisons,
        "tolerance": tolerance,
        "note": "默认只比较可复现指标；不同最优 trail 的 input/output 差异记为 informational。",
    }
    evidence.record_evidence(
        conn,
        "reproduction_check",
        payload=result,
        experiment_id=int(original["id"]),
    )
    return result


def experiment_summary(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """One row per cipher/method with the furthest completed experiment."""
    rows = query(
        conn,
        "SELECT id,slug,cipher_slug,method,target_rounds,best_result_json,status "
        "FROM experiments WHERE status='completed' ORDER BY id",
    )
    best: Dict[tuple, Dict[str, Any]] = {}
    for row in rows:
        item = dict(row)
        key = (item["cipher_slug"], item["method"])
        data = jload(item.get("best_result_json"), {}) or {}
        rounds = int(item.get("target_rounds") or data.get("rounds") or 0)
        probability = data.get("probability_log2")
        current = best.get(key)
        score = (rounds, probability if probability is not None else -10**9)
        if current is None or score > current["_score"]:
            best[key] = {
                "cipher": item["cipher_slug"],
                "method": item["method"],
                "experiments": 0,
                "best_rounds": rounds,
                "probability_log2": probability,
                "lower_bound_log2": data.get("log2_lower_bound"),
                "active_sboxes": data.get("active_sboxes"),
                "input_diff": data.get("input_diff") or data.get("input_mask"),
                "output_diff": data.get("output_diff") or data.get("output_mask"),
                "experiment_id": item["id"],
                "experiment_slug": item["slug"],
                "_score": score,
            }
        best[key]["experiments"] += 1
    out = []
    for item in best.values():
        item.pop("_score", None)
        out.append(item)
    out.sort(key=lambda x: (x["cipher"], x["method"]))
    return out


def _record_vector_run(conn: sqlite3.Connection, exp_id: int, cipher_slug: str,
                       best: Dict[str, Any], report_path: Optional[str]) -> Optional[int]:
    """Attach one run + metric rows to a reference-vector experiment.

    Older databases only stored the experiment row; the audit expects every
    completed experiment to have at least one run and result row.
    """
    existing = query_one(conn, "SELECT id FROM runs WHERE experiment_id=? LIMIT 1", (exp_id,))
    if existing:
        return int(existing["id"])
    status = str(best.get("status") or "completed")
    cur = conn.execute(
        "INSERT INTO runs (experiment_id,round_index,status,objective_value,result_json,artifact_path,log,created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            exp_id, 0, status, None, jdump(best), str(report_path) if report_path else None,
            "known-answer vectors", utcnow(),
        ),
    )
    run_id = int(cur.lastrowid)
    ok = 1 if status == "completed" and not best.get("failed") and not best.get("skipped") else 0
    for metric in ("vectors", "passed", "failed", "skipped"):
        value = best.get(metric)
        if value is None:
            continue
        conn.execute(
            "INSERT INTO results (experiment_id,run_id,metric,value,unit,verified,details_json) "
            "VALUES (?,?,?,?,?,?,?)",
            (exp_id, run_id, metric, float(value), "count", ok, jdump({"cipher": cipher_slug})),
        )
    conn.commit()
    return run_id


def annotate_reduced_boundaries(conn: sqlite3.Connection) -> int:
    """Annotate completed model experiments whose rounds stop short of the cipher."""
    rows = query(
        conn,
        "SELECT id, cipher_slug, best_result_json FROM experiments "
        "WHERE method!='vector-verify' AND best_result_json IS NOT NULL",
    )
    updated = 0
    for row in rows:
        best = jload(row["best_result_json"], {}) or {}
        if best.get("model_boundary") or best.get("rounds") is None:
            continue
        cipher_row = query_one(
            conn, "SELECT rounds FROM ciphers WHERE slug=?", (row["cipher_slug"],)
        )
        total_rounds = int(cipher_row["rounds"]) if cipher_row and cipher_row["rounds"] else 0
        try:
            reached = int(best.get("rounds") or 0)
        except (TypeError, ValueError):
            continue
        if total_rounds and reached < total_rounds:
            best["model_boundary"] = f"reduced-round experiment: {reached} of {total_rounds} rounds"
            conn.execute(
                "UPDATE experiments SET best_result_json=? WHERE id=?",
                (jdump(best), row["id"]),
            )
            updated += 1
    if updated:
        conn.commit()
    return updated


def backfill_vector_runs(conn: sqlite3.Connection) -> int:
    """Create missing run/result rows for existing vector-verify experiments."""
    rows = query(
        conn,
        "SELECT e.id, e.cipher_slug, e.best_result_json, e.report_path "
        "FROM experiments e WHERE e.method='vector-verify' "
        "AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.experiment_id=e.id)",
    )
    count = 0
    for row in rows:
        _record_vector_run(
            conn, int(row["id"]), str(row["cipher_slug"]),
            jload(row["best_result_json"], {}) or {},
            row["report_path"],
        )
        count += 1
    return count


def run_vector_experiment(conn: sqlite3.Connection, cipher_slug: str,
                          plan_id: Optional[int] = None) -> Dict[str, Any]:
    """Record a reference-vector check as an experiment.

    This is intentionally not a cryptanalytic search: it proves that the
    platform can execute the cipher's known-answer vectors, and its result is
    labelled ``vector-verify`` so gap reports do not confuse it with a
    differential/linear distinguisher.
    """
    exp = create_experiment(
        conn, cipher_slug, "vector-verify", 0,
        objective="known-answer",
        name=f"{cipher_slug.upper()} reference-vector check",
        config={"scope": "known-answer vectors"},
    )
    exp_id = int(exp["id"])
    result = health.verify_vectors(conn)
    items = [item for item in result["items"] if item["cipher"] == cipher_slug]
    passed = sum(1 for item in items if item["status"] == "pass")
    failed = sum(1 for item in items if item["status"] == "fail")
    skipped = sum(1 for item in items if item["status"] == "skipped")
    status = "completed" if items and failed == 0 and skipped == 0 else "failed"
    best = {
        "rounds": 0,
        "vectors": len(items),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "status": status,
    }
    report_path = DATA_DIR / "reports" / f"{exp['slug']}.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        "\n".join([
            f"# {cipher_slug} reference-vector check",
            "",
            f"- experiment: `{exp['slug']}`",
            f"- vectors: {len(items)}",
            f"- passed: {passed}",
            f"- failed: {failed}",
            f"- skipped: {skipped}",
            f"- status: {status}",
            "",
            "This experiment verifies known-answer vectors only; it is not a new cryptanalytic search.",
            "",
        ]),
        encoding="utf-8",
    )
    conn.execute(
        "UPDATE experiments SET status=?, best_result_json=?, report_path=?, finished_at=? WHERE id=?",
        (status, jdump(best), str(report_path), utcnow(), exp_id),
    )
    record_event(conn, exp_id, "verifier",
                 f"known-answer vectors: {passed}/{len(items)} passed, {failed} failed, {skipped} skipped")
    _record_vector_run(conn, exp_id, cipher_slug, best, str(report_path))
    conn.commit()
    exp = query_one(conn, "SELECT * FROM experiments WHERE id=?", (exp_id,))
    assert exp is not None
    return get_experiment(conn, str(exp_id)) or dict(exp)


def run_vector_experiments(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Record one reference-vector experiment per cipher that lacks one."""
    ciphers = [str(row["slug"]) for row in query(conn, "SELECT slug FROM ciphers ORDER BY slug")]
    out = []
    for slug in ciphers:
        exists = query_one(
            conn,
            "SELECT 1 FROM experiments WHERE cipher_slug=? AND method='vector-verify' LIMIT 1",
            (slug,),
        )
        if exists:
            continue
        out.append(run_vector_experiment(conn, slug))
    backfill_vector_runs(conn)
    return out


def get_experiment(conn: sqlite3.Connection, ident: str) -> Optional[Dict[str, Any]]:
    if ident.isdigit():
        row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (int(ident),))
    else:
        row = query_one(conn, "SELECT * FROM experiments WHERE slug=?", (ident,))
    if not row:
        return None
    exp = dict(row)
    exp["best_result"] = jload(exp.get("best_result_json"), {})
    exp["benchmark_comparison"] = jload(exp.get("benchmark_json"), {})
    exp["runs"] = []
    for r in query(conn, "SELECT * FROM runs WHERE experiment_id=? ORDER BY round_index", (exp["id"],)):
        d = dict(r)
        d["result"] = jload(d.get("result_json"), {})
        exp["runs"].append(d)
    exp["results"] = [dict(r) for r in query(conn, "SELECT * FROM results WHERE experiment_id=? ORDER BY id", (exp["id"],))]
    exp["events"] = [dict(r) for r in query(conn, "SELECT * FROM events WHERE experiment_id=? ORDER BY id", (exp["id"],))]
    return exp
