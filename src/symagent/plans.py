"""Research plans: LLM-proposed, human-approved, platform-executed."""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from typing import Any, Dict, List, Optional

from . import evidence
from .db import jdump, jload, query, query_one
from .research import pipeline


def _slug(text: str) -> str:
    s = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", text.lower()).strip("-")
    return s[:60] or "plan"


def create_plan(conn: sqlite3.Connection, title: str, spec: Dict[str, Any],
                source: str = "llm", hypothesis_key: Optional[str] = None,
                notes: Optional[str] = None) -> Dict[str, Any]:
    stamp = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    slug = f"plan-{stamp}-{_slug(title)}"
    conn.execute(
        "INSERT INTO plans (slug,title,source,hypothesis_key,kind,spec_json,status,notes) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            slug,
            title,
            source,
            hypothesis_key,
            spec.get("type") or ("needs_model" if spec.get("model_to_build") else "executable"),
            jdump(spec),
            "proposed",
            notes,
        ),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM plans WHERE slug=?", (slug,))
    assert row is not None
    return dict(row)


def list_plans(conn: sqlite3.Connection, status: Optional[str] = None,
               limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM plans"
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return [dict(r) for r in query(conn, sql, params)]


def get_plan(conn: sqlite3.Connection, ident: str) -> Optional[Dict[str, Any]]:
    if str(ident).isdigit():
        row = query_one(conn, "SELECT * FROM plans WHERE id=?", (int(ident),))
    else:
        row = query_one(conn, "SELECT * FROM plans WHERE slug=?", (str(ident),))
    if not row:
        return None
    plan = dict(row)
    plan["spec"] = jload(plan.get("spec_json"), {})
    plan["evidence"] = evidence.list_evidence(conn, plan_id=int(plan["id"]))
    return plan


def approve_plan(conn: sqlite3.Connection, ident: str) -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    conn.execute(
        "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("approved", plan["id"]),
    )
    conn.commit()
    return get_plan(conn, str(plan["id"]))  # type: ignore[return-value]


def _merge_timeout(spec: Dict[str, Any], timeout: float) -> float:
    return float(spec.get("timeout", timeout))


def run_plan(conn: sqlite3.Connection, ident: str, timeout: float = 60.0) -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    spec = plan.get("spec") or {}
    ptype = spec.get("type")
    if not ptype:
        if spec.get("model_to_build"):
            ptype = "needs_model"
        elif spec.get("cipher") and spec.get("max_rounds") is not None:
            ptype = "research"
        elif spec.get("cipher") and spec.get("rounds") is not None:
            ptype = "hull"
        elif spec.get("rounds") and spec.get("input_diff"):
            ptype = "sample"
    if ptype == "needs_model":
        conn.execute(
            "UPDATE plans SET status=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            ("blocked", "needs_model: implementation required", plan["id"]),
        )
        conn.commit()
        return {"ok": False, "status": "needs_model", "plan": get_plan(conn, str(plan["id"]))}

    if ptype == "research":
        exp = pipeline.run_experiment(
            conn,
            spec.get("cipher", "present"),
            method=spec.get("method", "differential"),
            max_rounds=int(spec.get("max_rounds", 4)),
            objective=spec.get("objective", "weight"),
            timeout=_merge_timeout(spec, timeout),
            engine=spec.get("engine", "auto"),
            variant=spec.get("variant"),
        )
        experiment_id = int(exp["id"])
        result = {"experiment": exp["slug"], "best": exp.get("best_result"), "status": exp["status"]}
    elif ptype in ("hull", "linear_hull"):
        if ptype == "linear_hull":
            from .analysis import gift_linear_hull

            result = gift_linear_hull.estimate(
                int(spec["rounds"]),
                max_trails=int(spec.get("max_trails", 4)),
                timeout=_merge_timeout(spec, timeout),
            )
        elif spec.get("cipher") == "gift":
            from .analysis import gift_hull

            result = gift_hull.estimate(
                int(spec["rounds"]),
                max_trails=int(spec.get("max_trails", 4)),
                timeout=_merge_timeout(spec, timeout),
            )
        else:
            from .analysis import present_hull

            result = present_hull.estimate(
                int(spec["rounds"]),
                max_trails=int(spec.get("max_trails", 4)),
                timeout=_merge_timeout(spec, timeout),
            )
        experiment_id = None
    elif ptype == "sample":
        from .analysis import gpu_gift

        result = gpu_gift.estimate(
            int(spec["rounds"]),
            int(spec["input_diff"], 16),
            int(spec["output_diff"], 16),
            samples=int(spec.get("samples", 1_000_000)),
            device=spec.get("device", "auto"),
        )
        experiment_id = None
    else:
        conn.execute(
            "UPDATE plans SET status=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            ("blocked", f"unsupported plan type: {ptype}", plan["id"]),
        )
        conn.commit()
        return {"ok": False, "status": "unsupported", "plan": get_plan(conn, str(plan["id"]))}

    conn.execute(
        "UPDATE plans SET status=?, experiment_id=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("done", experiment_id, plan["id"]),
    )
    conn.commit()
    best = (result.get("best") or {}) if isinstance(result, dict) else {}
    evidence.record_evidence(
        conn,
        "plan_run",
        payload={
            "plan_id": plan["id"],
            "spec": spec,
            "experiment": result.get("experiment") if isinstance(result, dict) else None,
            "status": result.get("status") if isinstance(result, dict) else None,
            "best_summary": {
                "rounds": best.get("rounds"),
                "probability_log2": best.get("probability_log2"),
                "active_sboxes": best.get("active_sboxes"),
                "verified": best.get("verified"),
            },
        },
        experiment_id=experiment_id,
        plan_id=int(plan["id"]),
    )
    return {"ok": True, "status": "done", "result": result, "plan": get_plan(conn, str(plan["id"]))}
