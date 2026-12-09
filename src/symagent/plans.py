"""Research plans: LLM-proposed, human-approved, platform-executed."""

from __future__ import annotations

import ast
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import evidence, usage
from .agent.llm import LLMClient, LLMError
from .config import ROOT, WORKSPACE_DIR, load_config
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
    if plan.get("status") == "done":
        raise ValueError("plan already done")
    conn.execute(
        "UPDATE plans SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("approved", plan["id"]),
    )
    conn.commit()
    return get_plan(conn, str(plan["id"]))  # type: ignore[return-value]


def reject_plan(conn: sqlite3.Connection, ident: str, reason: str = "") -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    conn.execute(
        "UPDATE plans SET status=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
        ("rejected", reason or "rejected by reviewer", plan["id"]),
    )
    conn.commit()
    return get_plan(conn, str(plan["id"]))  # type: ignore[return-value]


def _merge_timeout(spec: Dict[str, Any], timeout: float) -> float:
    return float(spec.get("timeout", timeout))


def run_plan(conn: sqlite3.Connection, ident: str, timeout: float = 60.0,
             force: bool = False) -> Dict[str, Any]:
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
    if plan.get("status") == "rejected":
        return {"ok": False, "status": "rejected", "plan": plan}
    if plan.get("source") == "llm" and plan.get("status") == "proposed" and not force:
        return {"ok": False, "status": "needs_approval", "plan": plan,
                "message": "LLM plan must be approved: symagent plan-approve <id>"}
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
        exp = pipeline.run_hull_experiment(
            conn,
            spec.get("cipher", "present"),
            method="linear" if ptype == "linear_hull" else "differential",
            rounds=int(spec["rounds"]),
            max_trails=int(spec.get("max_trails", 4)),
            timeout=_merge_timeout(spec, timeout),
        )
        experiment_id = int(exp["id"])
        result = {"experiment": exp["slug"], "best": exp.get("best_result"), "status": exp["status"]}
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
    elif ptype == "workspace_script":
        root = WORKSPACE_DIR.resolve()
        target = (root / spec.get("path", "")).resolve()
        if target != root and root not in target.parents:
            return {"ok": False, "status": "unsafe_path", "plan": plan}
        if not target.exists():
            return {"ok": False, "status": "missing_script", "plan": plan}
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")])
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
            )
            return {"ok": False, "status": "timeout", "plan": get_plan(conn, str(plan["id"]))}
        parsed: Dict[str, Any] = {}
        for line in reversed(proc.stdout.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                parsed = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        verification = parsed.get("verification") or {}
        ok = bool(parsed.get("ok")) and bool(verification.get("ok")) and proc.returncode == 0
        result = {
            "script": str(target),
            "returncode": proc.returncode,
            "stdout": proc.stdout[-12000:],
            "stderr": proc.stderr[-8000:],
            "parsed": parsed,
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
                "verification_ok": bool(verification.get("ok")),
            },
            path=str(target),
            plan_id=int(plan["id"]),
        )
        return {"ok": ok, "status": "done" if ok else "failed", "result": result,
                "plan": get_plan(conn, str(plan["id"]))}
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


def _generated_code_safe(code: str) -> bool:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    bad_imports = {"subprocess", "socket", "requests", "urllib", "shutil"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in bad_imports:
                    return False
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in bad_imports:
                return False
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if fn.value.id == "os" and fn.attr in {"system", "popen"}:
                    return False
            if isinstance(fn, ast.Name) and fn.id in {"eval", "exec"}:
                return False
    return True


def fill_plan(conn: sqlite3.Connection, ident: str, run: bool = False,
              timeout: float = 120.0, attempts: int = 1) -> Dict[str, Any]:
    """Ask the configured LLM to fill a scaffold's model.py, then optionally run it."""
    plan = get_plan(conn, ident)
    if not plan:
        raise ValueError(f"plan not found: {ident}")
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
    for attempt in range(1, attempts + 1):
        prompt = f"""You are filling a SymAgent model scaffold.
Plan: {plan['title']}
Spec: {jdump(spec)}
Scaffold: {model_path}
Read the README for the contract.

Return ONLY a complete Python file (no Markdown fence if possible).
Hard requirements:
- define run(*args, **kwargs) returning a JSON-serializable dict;
- define self_check(result) returning {{"ok": bool, ...}};
- __main__ prints one JSON object with keys ok, result, verification;
- no network, no subprocess, no os.system, no shutil.rmtree;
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
        text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
        code = text.strip()
        if code.startswith("```"):
            code = re.sub(r"^```(?:python)?\s*", "", code)
            code = re.sub(r"\s*```$", "", code)
        if len(code) > 200_000:
            feedback = "generated code exceeds 200k chars"
            last = {"ok": False, "error": feedback, "attempt": attempt}
            continue
        if not _generated_code_safe(code):
            feedback = "generated code contains forbidden API/import"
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
