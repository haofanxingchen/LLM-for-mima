"""Research plans: LLM-proposed, human-approved, platform-executed."""

from __future__ import annotations

import ast
import datetime as dt
import json
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import evidence, usage
from .agent.llm import LLMClient, LLMError
from .config import WORKSPACE_DIR, load_config, sandbox_env
from .db import jdump, jload, query, query_one
from .research import pipeline


def _slug(text: str) -> str:
    s = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", text.lower()).strip("-")
    return s[:60] or "plan"


def create_plan(conn: sqlite3.Connection, title: str, spec: Dict[str, Any],
                source: str = "llm", hypothesis_key: Optional[str] = None,
                notes: Optional[str] = None, validate: bool = False) -> Dict[str, Any]:
    if validate:
        spec = validate_plan_spec(spec)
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


def create_gap_plans(conn: sqlite3.Connection, limit: int = 5) -> List[Dict[str, Any]]:
    """Turn the top gap-radar entries into `needs_model` backlog plans."""
    from . import graph

    report = graph.gaps(conn)
    created: List[Dict[str, Any]] = []
    for item in report.get("items", []):
        if len(created) >= limit:
            break
        missing = item.get("missing_methods") or []
        if not missing:
            continue
        method = str(missing[0])
        tag = f"gap:{item['cipher']}:{method}"
        if query_one(conn, "SELECT id FROM plans WHERE hypothesis_key=?", (tag,)):
            continue
        spec = {
            "type": "needs_model",
            "model_to_build": f"{item['cipher']} {method} structural search model and independent verifier",
        }
        tpl = create_plan(
            conn,
            f"{item['cipher'].upper()} {method} search model",
            spec,
            source="gap-radar",
            hypothesis_key=tag,
            notes="generated from symagent gaps; missing: " + ", ".join(missing),
            validate=True,
        )
        created.append({
            "id": tpl["id"], "slug": tpl["slug"], "cipher": item["cipher"],
            "method": method, "status": tpl["status"], "spec": spec,
        })
    return created


def list_plans(conn: sqlite3.Connection, status: Optional[str] = None,
               limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM plans"
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = []
    for row in query(conn, sql, params):
        item = dict(row)
        spec = jload(item.get("spec_json"), {}) or {}
        item["spec"] = spec
        item["proxy"] = bool(spec.get("proxy"))
        rows.append(item)
    return rows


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
    child = query_one(
        conn,
        "SELECT id,slug,title,status FROM plans WHERE hypothesis_key=? AND kind='workspace_script' ORDER BY id DESC LIMIT 1",
        (plan["slug"],),
    )
    plan["child_plan"] = dict(child) if child else None
    if plan.get("experiment_id"):
        exp = query_one(
            conn,
            "SELECT id,slug,status,report_path FROM experiments WHERE id=?",
            (plan["experiment_id"],),
        )
        plan["experiment"] = dict(exp) if exp else None
    else:
        plan["experiment"] = None
    return plan


def approve_plan(conn: sqlite3.Connection, ident: str) -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    if plan.get("status") == "done":
        raise ValueError("plan already done")
    conn.execute(
        "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("approved", plan["id"]),
    )
    conn.commit()
    evidence.record_evidence(
        conn,
        "plan_approval",
        payload={"plan_id": plan["id"], "slug": plan["slug"], "status": "approved"},
        plan_id=int(plan["id"]),
    )
    return get_plan(conn, str(plan["id"]))  # type: ignore[return-value]


def reject_plan(conn: sqlite3.Connection, ident: str, reason: str = "") -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    reason = reason or "rejected by reviewer"
    conn.execute(
        "UPDATE plans SET status=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("rejected", reason, plan["id"]),
    )
    conn.commit()
    evidence.record_evidence(
        conn,
        "plan_rejection",
        payload={"plan_id": plan["id"], "slug": plan["slug"], "status": "rejected",
                 "reason": reason},
        plan_id=int(plan["id"]),
    )
    return get_plan(conn, str(plan["id"]))  # type: ignore[return-value]


def _merge_timeout(spec: Dict[str, Any], timeout: float) -> float:
    return min(float(spec.get("timeout", timeout)), float(timeout))


RESEARCH_CIPHERS = {
    "present", "gift", "speck", "simon", "sm4",
    # Structural models added for the remaining target ciphers.
    "tea", "xtea", "hight", "clefia", "camellia", "belt", "gimli", "sha3",
    "zuc", "chacha20", "salsa20", "grain-128", "grain-128aead", "trivium",
    "alzette", "xoodoo",
}
HULL_CIPHERS = {"present", "gift", "simon", "sm4"}
RESEARCH_METHODS = {"differential", "linear"}
RESEARCH_ENGINES = {"auto", "sat", "cpsat", "smt", "milp", "arx-dp-beam"}


def validate_plan_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and lightly normalize an LLM/human plan spec.

    Unknown types and obviously impossible field combinations are rejected
    before they become executable plans.  This is deliberately conservative:
    a plan that needs a new engine should use ``needs_model``.
    """
    if not isinstance(spec, dict):
        raise ValueError("plan spec must be an object")
    ptype = spec.get("type")
    if not ptype and spec.get("model_to_build"):
        ptype = "needs_model"
    if ptype == "needs_model":
        if not str(spec.get("model_to_build") or "").strip():
            raise ValueError("needs_model requires model_to_build")
        return {"type": "needs_model", "model_to_build": str(spec["model_to_build"])}
    if ptype == "research":
        cipher = str(spec.get("cipher") or "").lower()
        method = str(spec.get("method") or "differential").lower()
        engine = str(spec.get("engine") or "auto").lower()
        if cipher not in RESEARCH_CIPHERS:
            raise ValueError(f"research cipher must be one of {sorted(RESEARCH_CIPHERS)}")
        if method not in RESEARCH_METHODS:
            raise ValueError(f"research method must be one of {sorted(RESEARCH_METHODS)}")
        hull_markers = " ".join(
            str(spec.get(key) or "")
            for key in ("kind", "claim_type", "claim_contract", "verifier", "objective")
        ).lower()
        if "hull" in method or "hull" in hull_markers:
            raise ValueError(
                "hull plans must use type=linear_hull or type=hull, not type=research"
            )
        if engine not in RESEARCH_ENGINES:
            raise ValueError(f"research engine must be one of {sorted(RESEARCH_ENGINES)}")
        rounds = int(spec.get("max_rounds") or 0)
        if not 1 <= rounds <= 12:
            raise ValueError("research max_rounds must be in 1..12")
        return {**spec, "type": ptype, "cipher": cipher, "method": method,
                "engine": engine, "max_rounds": rounds}
    if ptype in ("hull", "linear_hull"):
        cipher = str(spec.get("cipher") or "").lower()
        if cipher not in HULL_CIPHERS:
            raise ValueError(f"hull cipher must be one of {sorted(HULL_CIPHERS)}")
        rounds = int(spec.get("rounds") or 0)
        if not 1 <= rounds <= 8:
            raise ValueError("hull rounds must be in 1..8")
        trails = int(spec.get("max_trails") or 4)
        if not 1 <= trails <= 50:
            raise ValueError("max_trails must be in 1..50")
        method = str(spec.get("method") or ("linear" if ptype == "linear_hull" else "differential")).lower()
        # Accept both the descriptive plan-type spelling and the analysis
        # method spelling; the executor expects the latter.
        method = {
            "linear-hull": "linear",
            "linear_hull": "linear",
            "differential-hull": "differential",
            "differential_hull": "differential",
        }.get(method, method)
        if method not in ("differential", "linear"):
            raise ValueError("hull method must be differential or linear")
        if cipher == "simon" and method == "linear":
            raise ValueError("SIMON linear hull is not implemented; use differential")
        return {**spec, "type": ptype, "cipher": cipher, "rounds": rounds,
                "max_trails": trails, "method": method}
    if ptype == "sample":
        if str(spec.get("cipher") or "gift").lower() != "gift":
            raise ValueError("sample is currently implemented for GIFT-64 only")
        rounds = int(spec.get("rounds") or 0)
        if not 1 <= rounds <= 12:
            raise ValueError("sample rounds must be in 1..12")
        for key in ("input_diff", "output_diff"):
            value = str(spec.get(key) or "")
            if not value or any(c not in "0123456789abcdefABCDEF" for c in value):
                raise ValueError(f"sample {key} must be a hex string")
        return {**spec, "type": ptype, "cipher": "gift", "rounds": rounds}
    if ptype == "workspace_script":
        path = str(spec.get("path") or "").strip()
        if not path:
            raise ValueError("workspace_script requires path")
        return {**spec, "type": ptype, "path": path}
    raise ValueError(f"unsupported plan type: {ptype}")


def _sync_parent_status(conn: sqlite3.Connection, plan: Dict[str, Any],
                        ok: bool) -> None:
    """Keep a scaffolded parent plan in sync with its workspace-script child."""
    parent_slug = plan.get("hypothesis_key")
    if not parent_slug:
        return
    parent = query_one(
        conn,
        "SELECT id,status FROM plans WHERE slug=? AND kind!='workspace_script'",
        (parent_slug,),
    )
    if not parent or parent["status"] not in ("approved", "scaffolded", "filled"):
        return
    conn.execute(
        "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("done" if ok else "failed", parent["id"]),
    )
    conn.commit()


def run_plan(conn: sqlite3.Connection, ident: str, timeout: float = 60.0,
             force: bool = False, max_seconds: Optional[float] = None) -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    if plan.get("status") == "rejected":
        return {"ok": False, "status": "rejected", "plan": plan}
    if plan.get("source") in ("llm", "campaign") and plan.get("status") == "proposed" and not force:
        return {"ok": False, "status": "needs_approval", "plan": plan,
                "message": "LLM/campaign plan must be approved: symagent plan-approve <id> "
                           "or run campaign-run --autonomous"}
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
        deadline = time.monotonic() + max_seconds if max_seconds and max_seconds > 0 else None
        exp = pipeline.run_experiment(
            conn,
            spec.get("cipher", "present"),
            method=spec.get("method", "differential"),
            max_rounds=int(spec.get("max_rounds", 4)),
            objective=spec.get("objective", "weight"),
            timeout=_merge_timeout(spec, timeout),
            engine=spec.get("engine", "auto"),
            variant=spec.get("variant"),
            plan_id=int(plan["id"]),
            deadline=deadline,
        )
        experiment_id = int(exp["id"])
        result = {"experiment": exp["slug"], "best": exp.get("best_result"), "status": exp["status"]}
    elif ptype in ("hull", "linear_hull"):
        hull_method = "linear" if ptype == "linear_hull" else str(spec.get("method") or "differential")
        hull_timeout = _merge_timeout(spec, timeout)
        if max_seconds and max_seconds > 0:
            hull_timeout = min(hull_timeout, float(max_seconds))
        exp = pipeline.run_hull_experiment(
            conn,
            spec.get("cipher", "present"),
            method=hull_method,
            rounds=int(spec["rounds"]),
            max_trails=int(spec.get("max_trails", 4)),
            timeout=hull_timeout,
            plan_id=int(plan["id"]),
            same_weight=bool(spec.get("same_weight", False)),
            endpoint_attempts=int(spec.get("endpoint_attempts", 1)),
        )
        experiment_id = int(exp["id"])
        result = {"experiment": exp["slug"], "best": exp.get("best_result"), "status": exp["status"]}
    elif ptype == "sample":
        exp = pipeline.run_sample_experiment(
            conn,
            rounds=int(spec["rounds"]),
            input_diff=str(spec["input_diff"]),
            output_diff=str(spec["output_diff"]),
            samples=int(spec.get("samples", 1_000_000)),
            batch_size=int(spec.get("batch_size", 262_144)),
            device=spec.get("device", "auto"),
            seed=int(spec.get("seed", 0)),
            plan_id=int(plan["id"]),
        )
        experiment_id = int(exp["id"])
        result = {"experiment": exp["slug"], "best": exp.get("best_result"), "status": exp["status"]}
    elif ptype == "workspace_script":
        root = WORKSPACE_DIR.resolve()
        target = (root / spec.get("path", "")).resolve()
        if target != root and root not in target.parents:
            return {"ok": False, "status": "unsafe_path", "plan": plan}
        if not target.exists():
            return {"ok": False, "status": "missing_script", "plan": plan}
        env = sandbox_env()
        try:
            proc = subprocess.run(
                [sys.executable, str(target), *[str(x) for x in spec.get("args", [])]],
                cwd=str(target.parent),
                env=env,
                capture_output=True,
                text=True,
                timeout=_merge_timeout(spec, timeout),
            )
        except subprocess.TimeoutExpired:
            conn.execute(
                "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                ("failed", plan["id"]),
            )
            conn.commit()
            evidence.record_evidence(
                conn,
                "workspace_script",
                payload={"plan_id": plan["id"], "error": "timeout"},
                path=str(target),
                plan_id=int(plan["id"]),
                snapshot=True,
            )
            _sync_parent_status(conn, plan, False)
            return {"ok": False, "status": "timeout", "plan": get_plan(conn, str(plan["id"]))}
        parsed: Dict[str, Any] = {}
        for line in reversed(proc.stdout.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                candidate = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict) and ("verification" in candidate or "ok" in candidate):
                parsed = candidate
                break
        verification = parsed.get("verification") if isinstance(parsed.get("verification"), dict) else {}
        contract_ok = (
            isinstance(parsed.get("ok"), bool)
            and isinstance(parsed.get("verification"), dict)
            and isinstance(verification.get("ok"), bool)
        )
        ok = contract_ok and parsed["ok"] is True and verification["ok"] is True and proc.returncode == 0
        result = {
            "script": str(target),
            "returncode": proc.returncode,
            "stdout": proc.stdout[-12000:],
            "stderr": proc.stderr[-8000:],
            "parsed": parsed,
            "contract_ok": contract_ok,
            "verification_ok": bool(verification.get("ok")),
        }
        experiment_id = None
        conn.execute(
            "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            ("done" if ok else "failed", plan["id"]),
        )
        conn.commit()
        evidence.record_evidence(
            conn,
            "workspace_script",
            payload={
                "plan_id": plan["id"],
                "spec": spec,
                "returncode": proc.returncode,
                "stdout_tail": proc.stdout[-4000:],
                "stderr_tail": proc.stderr[-2000:],
                "parsed": parsed,
                "contract_ok": contract_ok,
                "verification_ok": bool(verification.get("ok")),
            },
            path=str(target),
            plan_id=int(plan["id"]),
            snapshot=True,
        )
        _sync_parent_status(conn, plan, ok)
        return {"ok": ok, "status": "done" if ok else "failed", "result": result,
                "plan": get_plan(conn, str(plan["id"]))}
    else:
        conn.execute(
            "UPDATE plans SET status=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            ("blocked", f"unsupported plan type: {ptype}", plan["id"]),
        )
        conn.commit()
        return {"ok": False, "status": "unsupported", "plan": get_plan(conn, str(plan["id"]))}

    experiment_status = result.get("status") if isinstance(result, dict) else None
    if experiment_status == "completed":
        plan_status = "done"
    elif experiment_status == "partial":
        plan_status = "partial"
    elif experiment_status in ("no_result", "failed", "timeout"):
        plan_status = "failed"
    else:
        plan_status = "failed"
    ok = plan_status == "done"
    conn.execute(
        "UPDATE plans SET status=?, experiment_id=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        (plan_status, experiment_id, plan["id"]),
    )
    conn.commit()
    best = (result.get("best") or {}) if isinstance(result, dict) else {}
    evidence.record_evidence(
        conn,
        "plan_run",
        payload={
            "plan_id": plan["id"],
            "spec": spec,
            "proxy": bool(spec.get("proxy")),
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
    return {"ok": ok, "status": plan_status, "proxy": bool(spec.get("proxy")),
            "result": result, "plan": get_plan(conn, str(plan["id"]))}


def run_approved(conn: sqlite3.Connection, limit: int = 5,
                 timeout: float = 60.0) -> Dict[str, Any]:
    """Execute a small queue of human-approved plans.

    This is the safe automation boundary: LLM plans stay ``proposed`` until a
    reviewer approves them; only then can the platform drain them in a batch.
    """
    rows = query(
        conn,
        "SELECT id FROM plans WHERE status='approved' ORDER BY id LIMIT ?",
        (max(1, min(int(limit), 20)),),
    )
    results = []
    for row in rows:
        result = run_plan(conn, str(row["id"]), timeout=timeout)
        results.append({
            "plan_id": row["id"],
            "ok": result.get("ok"),
            "status": result.get("status"),
        })
    return {"ran": len(results), "ok": all(r["ok"] for r in results) if results else True,
            "results": results}


def scaffold_plan(conn: sqlite3.Connection, ident: str) -> Dict[str, Any]:
    """Create an editable model skeleton for a needs_model plan."""
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    spec = plan.get("spec") or {}
    outdir = WORKSPACE_DIR / "plans" / plan["slug"]
    outdir.mkdir(parents=True, exist_ok=True)
    model_path = outdir / "model.py"
    readme_path = outdir / "README.md"
    model = f'''"""Model scaffold for plan: {plan['title']}

Plan spec:
{jdump(spec)}

Contract for `symagent plan-run`:
- print one JSON object to stdout;
- require {{"ok": true, "result": ..., "verification": {{"ok": true, ...}}}};
- self_check() must independently validate the result.
"""
from __future__ import annotations

import json


def run(*args, **kwargs):
    """Implement the bounded pilot described in README.md."""
    return {{
        "ok": False,
        "result": {{}},
        "verification": {{"ok": False, "reason": "not implemented"}},
    }}


def self_check(result) -> dict:
    """Independently check the result; never reuse the search state."""
    return {{"ok": False, "reason": "not implemented"}}


if __name__ == "__main__":
    result = run()
    result["verification"] = self_check(result)
    print(json.dumps(result, ensure_ascii=False))
'''
    readme = f"""# {plan['title']}

- plan id: {plan['id']}
- source: {plan.get('source')}
- status: scaffolded
- model_to_build: {spec.get('model_to_build', '')}

## Execution contract

1. `model.py` must expose `run(**kwargs)` and `self_check()`.
2. `run` should return a JSON-serializable dict with a bounded pilot result.
3. `self_check` must independently validate the result, not reuse the search state.
4. Do not claim novelty; record proxy/needs_model boundaries.
"""
    model_path.write_text(model, encoding="utf-8")
    readme_path.write_text(readme, encoding="utf-8")
    conn.execute(
        "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("scaffolded", plan["id"]),
    )
    conn.commit()
    rel_script = model_path.relative_to(WORKSPACE_DIR).as_posix()
    child = create_plan(
        conn,
        f"{plan['title']} — workspace run",
        {"type": "workspace_script", "path": rel_script, "timeout": 120},
        source="scaffold",
        hypothesis_key=plan["slug"],
        notes=f"Auto-created runnable plan for scaffold {plan['slug']}",
    )
    evidence.record_evidence(
        conn,
        "plan_scaffold",
        payload={
            "plan_id": plan["id"],
            "model_path": str(model_path),
            "readme": str(readme_path),
            "run_plan_id": child["id"],
            "run_plan_slug": child["slug"],
        },
        path=str(readme_path),
        plan_id=int(plan["id"]),
        snapshot=True,
    )
    return {
        "ok": True,
        "model_path": str(model_path),
        "readme_path": str(readme_path),
        "run_plan_id": child["id"],
        "run_plan_slug": child["slug"],
        "plan": get_plan(conn, str(plan["id"])),
    }


def _child_plan(conn: sqlite3.Connection, plan: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    row = query_one(
        conn,
        "SELECT * FROM plans WHERE hypothesis_key=? AND kind='workspace_script' ORDER BY id DESC LIMIT 1",
        (plan["slug"],),
    )
    return dict(row) if row else None


def _generated_code_issue(code: str) -> Optional[str]:
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return f"syntax error: {exc}"
    bad_imports = {"subprocess", "socket", "requests", "urllib", "shutil",
                   "ctypes", "importlib", "pickle", "marshal"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name.split(".")[0]
                if name in bad_imports:
                    return f"forbidden import: {name}"
        elif isinstance(node, ast.ImportFrom):
            name = (node.module or "").split(".")[0]
            if name in bad_imports:
                return f"forbidden import: {name}"
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute):
                if fn.attr in {"read_text", "read_bytes", "write_text", "write_bytes"}:
                    return f"forbidden file method: {fn.attr}"
                if isinstance(fn.value, ast.Name) and fn.value.id == "os" and fn.attr in {"system", "popen", "getenv"}:
                    return f"forbidden API: os.{fn.attr}"
            if isinstance(fn, ast.Name) and fn.id in {"open", "eval", "exec", "__import__", "compile"}:
                return f"forbidden API: {fn.id}"
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os" and node.attr == "environ":
                return "forbidden API: os.environ"
    return None


def _generated_code_safe(code: str) -> bool:
    return _generated_code_issue(code) is None


def fill_plan(conn: sqlite3.Connection, ident: str, run: bool = False,
              timeout: float = 120.0, attempts: int = 1,
              max_seconds: float = 900.0, max_total_tokens: int = 0,
              force: bool = False) -> Dict[str, Any]:
    """Ask the configured LLM to fill a scaffold's model.py, then optionally run it.

    ``max_seconds`` is a wall-clock budget for the whole fill/repair loop;
    ``max_total_tokens`` (when > 0) caps prompt+completion tokens reported by
    the provider.  Both budgets are checked before each new LLM call.
    """
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    if plan.get("source") == "llm" and plan.get("status") == "proposed" and not force:
        return {"ok": False, "error": "needs_approval",
                "message": "LLM plan must be approved before fill/execute: symagent plan-approve <id>"}
    child = _child_plan(conn, plan)
    model_path = WORKSPACE_DIR / "plans" / plan["slug"] / "model.py"
    if child is None or not model_path.exists():
        scaffold = scaffold_plan(conn, ident)
        model_path = Path(scaffold["model_path"])
        child = get_plan(conn, str(scaffold["run_plan_id"]))
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured; set .env / provider"}
    spec = plan.get("spec") or {}
    client = LLMClient(llm.get("base_url", ""), llm.get("api_key", ""), llm.get("model", ""), timeout=int(timeout))
    feedback = ""
    attempts = max(1, min(int(attempts), 4))
    last: Dict[str, Any] = {"ok": False, "error": "no attempt"}
    started = time.monotonic()
    spent_tokens = 0
    calls = 0
    for attempt in range(1, attempts + 1):
        if max_seconds > 0 and time.monotonic() - started >= max_seconds:
            return {"ok": False, "error": "time_budget_exceeded", "attempts": calls,
                    "spent_tokens": spent_tokens, "elapsed_seconds": round(time.monotonic() - started, 2)}
        if max_total_tokens > 0 and spent_tokens >= max_total_tokens:
            return {"ok": False, "error": "token_budget_exceeded", "attempts": calls,
                    "spent_tokens": spent_tokens, "elapsed_seconds": round(time.monotonic() - started, 2)}
        prompt = f"""You are filling a SymAgent model scaffold.
Plan: {plan['title']}
Spec: {jdump(spec)}
Scaffold: {model_path}
The README describes the contract; do not read files at runtime.

Return ONLY a complete Python file (no Markdown fence if possible).
Hard requirements:
- define run(*args, **kwargs) returning a JSON-serializable dict;
- define self_check(result) returning {{"ok": bool, ...}};
- __main__ prints one JSON object with keys ok, result, verification;
- no network, no subprocess, no os.system, no shutil.rmtree;
- no open() or Path.read_text/write_text; return JSON only through stdout;
- keep runtime bounded (< 60s for small parameters);
- if you cannot solve, return ok=False and a clear reason.
""" + (f"\nPrevious attempt failed. Fix the code using this feedback:\n{feedback[:6000]}\n" if feedback else "")
        try:
            data = client.chat(
                [{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=int(llm.get("max_tokens", 4096)),
            )
        except LLMError as exc:
            return {"ok": False, "error": str(exc), "attempts": attempt - 1}
        usage.record_usage(conn, llm.get("provider"), llm.get("model"), "plan_fill", data)
        calls += 1
        spent_tokens += int((data.get("usage") or {}).get("total_tokens") or 0)
        text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
        code = text.strip()
        if code.startswith("```"):
            code = re.sub(r"^```(?:python)?\s*", "", code)
            code = re.sub(r"\s*```$", "", code)
        if len(code) > 200_000:
            feedback = "generated code exceeds 200k chars"
            last = {"ok": False, "error": feedback, "attempt": attempt}
            continue
        issue = _generated_code_issue(code)
        if issue:
            feedback = f"generated code rejected: {issue}"
            last = {"ok": False, "error": feedback, "attempt": attempt, "raw": text[:2000]}
            continue
        if "def run" not in code or "def self_check" not in code:
            feedback = "generated code missing run/self_check"
            last = {"ok": False, "error": feedback, "attempt": attempt, "raw": text[:2000]}
            continue
        model_path.write_text(code, encoding="utf-8")
        evidence.record_evidence(
            conn,
            "plan_fill",
            payload={
                "plan_id": plan["id"],
                "attempt": attempt,
                "model": llm.get("model"),
                "provider": llm.get("provider"),
                "code_sha256": __import__("hashlib").sha256(code.encode()).hexdigest(),
                "prompt_tail": prompt[-2000:],
            },
            path=str(model_path),
            plan_id=int(plan["id"]),
            snapshot=True,
        )
        conn.execute(
            "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            ("filled", plan["id"]),
        )
        conn.commit()
        result: Dict[str, Any] = {
            "ok": True,
            "filled": True,
            "attempt": attempt,
            "attempts": attempts,
            "spent_tokens": spent_tokens,
            "elapsed_seconds": round(time.monotonic() - started, 2),
            "model_path": str(model_path),
            "run_plan_id": child["id"] if child else None,
            "plan": get_plan(conn, str(plan["id"])),
        }
        if run and child:
            run_result = run_plan(conn, str(child["id"]), timeout=timeout)
            result["run"] = run_result
            if run_result.get("ok"):
                return result
            run_payload = run_result.get("result") or {}
            parsed = run_payload.get("parsed") or {}
            feedback = jdump({
                "verification": parsed.get("verification"),
                "result": parsed.get("result"),
                "returncode": run_payload.get("returncode"),
                "stderr": run_payload.get("stderr"),
                "stdout_tail": (run_payload.get("stdout") or "")[-4000:],
            })
            last = result
            continue
        return result
    return last
