"""Multi-role research team runner with checkpoints and living memory.

The single-loop agent could already plan/execute one session.  This module
adds the organisational layer borrowed from CipherLab: a run drives several
role-specialised sessions in sequence (scout -> theorist -> experimenter ->
verifier -> steward -> critic), each with its own system prompt, tool
allowlist, isolation mode and budget, passing concise handoffs through a
blackboard and updating the bounded living memory between steps.

Every step is persisted in ``team_runs.state_json`` so an interrupted run can
be resumed with ``resume``.
"""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import living_memory, prior_art, roles
from .agent import loop as loop_lib
from .agent import sessions as sessions_lib
from .config import DATA_DIR, load_config
from .db import jdump, jload, query, query_one, utcnow

DEFAULT_ROLES = ["scout", "theorist", "experimenter", "verifier", "steward"]
# A step that reached max_tool_rounds still produced a final summary via the
# forced summary call; treat it as a usable handoff instead of pausing the team.
OK_STEP_STATUSES = {"completed", "max_rounds"}


def _slug(goal: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9]+", "-", str(goal or "team"))[:36].strip("-").lower()
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"team-{stamp}-{base or 'run'}"


def team_root() -> Path:
    root = DATA_DIR / "team_runs"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS team_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT UNIQUE NOT NULL,
            goal TEXT NOT NULL,
            roles_json TEXT,
            status TEXT DEFAULT 'running',
            state_json TEXT,
            summary TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            finished_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_team_runs_status ON team_runs(status, created_at);
        """
    )
    conn.commit()


def parse_roles(text: Optional[str]) -> List[str]:
    if not text:
        return list(DEFAULT_ROLES)
    items = [x.strip().lower() for x in str(text).replace("，", ",").split(",") if x.strip()]
    for item in items:
        roles.get_role(item)  # validate
    return items


def create_run(conn: sqlite3.Connection, goal: str, roles_seq: Optional[List[str]] = None,
               *, cipher: Optional[str] = None, method: Optional[str] = None,
               max_tool_rounds: int = 6, max_tokens: int = 0,
               max_seconds_per_role: float = 240.0, total_seconds: float = 0.0) -> Dict[str, Any]:
    _ensure_tables(conn)
    seq = list(roles_seq) if roles_seq else list(DEFAULT_ROLES)
    for role in seq:
        roles.get_role(role)
    slug = _slug(goal)
    state = {
        "goal": goal,
        "cipher": cipher,
        "method": method,
        "roles": seq,
        "options": {
            "max_tool_rounds": int(max_tool_rounds),
            "max_tokens": int(max_tokens),
            "max_seconds_per_role": float(max_seconds_per_role),
            "total_seconds": float(total_seconds),
        },
        "steps": [],
    }
    cur = conn.execute(
        "INSERT INTO team_runs (slug,goal,roles_json,status,state_json,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (slug, goal, jdump(seq), "pending", jdump(state), utcnow(), utcnow()),
    )
    conn.commit()
    return get_run(conn, int(cur.lastrowid)) or {}


def _load(conn: sqlite3.Connection, ident: Any) -> Optional[Dict[str, Any]]:
    _ensure_tables(conn)
    if str(ident).isdigit():
        row = query_one(conn, "SELECT * FROM team_runs WHERE id=?", (int(ident),))
    else:
        row = query_one(conn, "SELECT * FROM team_runs WHERE slug=?", (str(ident),))
    if not row:
        return None
    item = dict(row)
    item["roles"] = jload(item.pop("roles_json", None), []) or []
    item["state"] = jload(item.pop("state_json", None), {}) or {}
    return item


def get_run(conn: sqlite3.Connection, ident: Any) -> Optional[Dict[str, Any]]:
    return _load(conn, ident)


def list_runs(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    _ensure_tables(conn)
    rows = query(
        conn,
        "SELECT id,slug,goal,roles_json,status,summary,created_at,updated_at,finished_at "
        "FROM team_runs ORDER BY id DESC LIMIT ?",
        (max(1, int(limit)),),
    )
    out = []
    for row in rows:
        item = dict(row)
        item["roles"] = jload(item.pop("roles_json", None), []) or []
        out.append(item)
    return out


def _save_state(conn: sqlite3.Connection, run_id: int, state: Dict[str, Any], status: str,
                summary: Optional[str] = None, finished: bool = False) -> None:
    conn.execute(
        "UPDATE team_runs SET state_json=?, status=?, summary=COALESCE(?, summary), "
        "updated_at=?, finished_at=? WHERE id=?",
        (
            jdump(state), status, summary, utcnow(),
            utcnow() if finished else None, int(run_id),
        ),
    )
    conn.commit()


def _blackboard_path(run: Dict[str, Any]) -> Path:
    folder = team_root() / str(run["slug"])
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "blackboard.md"


def _write_blackboard(run: Dict[str, Any]) -> Path:
    state = run["state"]
    lines = [
        f"# Team Run: {run['goal']}",
        "",
        f"- run: #{run['id']} `{run['slug']}`；状态：{run.get('status')}",
        f"- 角色序列：{' -> '.join(state.get('roles') or [])}",
        "",
    ]
    for step in state.get("steps") or []:
        lines.append(f"## {step.get('role')} [{step.get('status')}]")
        if step.get("session_id"):
            lines.append(f"- session: #{step['session_id']}")
        lines.append("")
        lines.append(str(step.get("summary") or step.get("error") or "（无交接摘要）"))
        lines.append("")
    gate = state.get("prior_art_gate")
    if isinstance(gate, dict) and gate.get("verdict"):
        lines.insert(5, "")
        lines.insert(5, prior_art.render_markdown(gate))
    path = _blackboard_path(run)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _handoff_prompt(run: Dict[str, Any], role: str, step_index: int) -> str:
    state = run["state"]
    role_cfg = roles.get_role(role)
    prev = [s for s in state.get("steps") or [] if s.get("status") in OK_STEP_STATUSES]
    lines = [
        f"团队研究目标：{run['goal']}",
        f"你的角色：{role}（{role_cfg['title']}，第 {step_index + 1}/{len(state.get('roles') or [])} 步）。",
    ]
    if state.get("cipher"):
        lines.append(f"目标算法：{state['cipher']}" + (f"；方法：{state.get('method')}" if state.get("method") else ""))
    isolation = str(role_cfg.get("isolation") or "standard").lower()
    if isolation in ("clean_room", "zero_import"):
        lines.append(
            "\n## 隔离边界（clean_room / zero_import）\n"
            "为防止自我确认偏差，系统已故意隐藏前序角色的实验结论与数值摘要。"
            "请仅依据研究目标、目标算法/方法、纯原语（PRIMITIVES）与你的独立复算/探针得出结论。"
        )
    else:
        gate = state.get("prior_art_gate")
        if isinstance(gate, dict) and gate.get("verdict"):
            lines.append("\n## 立项前自主查重与科研价值预审（系统自动检索）")
            lines.append(
                f"- 研判结论：`{gate.get('verdict')}`（{gate.get('verdict_label_zh')}，综合评分 **{gate.get('overall_score')}/100**，在线状态=`{(gate.get('online_literature') or {}).get('online_status')}`）"
            )
            for reason in (gate.get("summary_reasons") or [])[:3]:
                lines.append(f"- 依据：{reason}")
            for piv in (gate.get("pivot_suggestions") or [])[:2]:
                lines.append(f"- 替代方向参考：{piv.get('title')}")
        if prev:
            lines.append("\n## 前序角色交接摘要（只读参考，仍须自行验证）")
            for item in prev[-4:]:
                text = str(item.get("summary") or "")
                if len(text) > 1800:
                    text = text[:1800].rstrip() + "…"
                lines.append(f"### {item.get('role')}（session #{item.get('session_id')}）\n{text or '（空）'}")
    lines.append(
        "\n## 本步要求\n"
        "1. 根据角色职责与已加载技能，调用允许的工具完成本步（不超过 max_tool_rounds 次工具轮）。\n"
        "2. 完成后必须调用 finish，给出：做了什么、证据/实验/会话编号、结论边界（能写什么/不能写什么）、下一步建议。\n"
        "3. 不要越权使用未提供的工具；不要重复历史失败配置；不得编造数据。"
    )
    return "\n".join(lines)


def run_existing(conn: sqlite3.Connection, ident: Any, *, resume: bool = False,
                 max_tool_rounds: Optional[int] = None, max_tokens: Optional[int] = None,
                 max_seconds_per_role: Optional[float] = None,
                 total_seconds: Optional[float] = None,
                 stream: bool = False,
                 on_event: Optional[Callable[[Dict[str, Any]], None]] = None) -> Dict[str, Any]:
    def _emit(evt: Dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(evt)
            except Exception:
                pass

    run = _load(conn, ident)
    if not run:
        raise ValueError(f"team run not found: {ident}")
    state = run["state"]
    options = state.setdefault("options", {})
    if max_tool_rounds is not None:
        options["max_tool_rounds"] = int(max_tool_rounds)
    if max_tokens is not None:
        options["max_tokens"] = int(max_tokens)
    if max_seconds_per_role is not None:
        options["max_seconds_per_role"] = float(max_seconds_per_role)
    if total_seconds is not None:
        options["total_seconds"] = float(total_seconds)
    steps: List[Dict[str, Any]] = state.setdefault("steps", [])
    done_roles = {s.get("role") for s in steps if s.get("status") in OK_STEP_STATUSES}
    seq = list(state.get("roles") or DEFAULT_ROLES)

    cfg = load_config()
    llm_cfg = cfg.get("llm", {})
    _emit({"type": "team_started", "run_id": run["id"], "slug": run["slug"], "roles": seq, "goal": run["goal"]})
    if not (llm_cfg.get("api_key") and llm_cfg.get("model")):
        run["status"] = "paused"
        state["last_error"] = "LLM not configured (SYMAGENT_LLM_API_KEY / SYMAGENT_LLM_MODEL)"
        _save_state(conn, run["id"], state, "paused", state["last_error"])
        _emit({"type": "team_paused", "run_id": run["id"], "error": state["last_error"]})
        return {**run, "state": state, "status": "paused", "error": state["last_error"]}

    try:
        living_memory.sync_from_db(conn)
    except Exception:
        pass
    if not state.get("prior_art_gate"):
        try:
            gate_res = prior_art.assess_research_value(
                conn,
                run["goal"],
                cipher=state.get("cipher"),
                method=state.get("method"),
                online=bool(options.get("online_prior_art", True)),
                timeout_seconds=6.0,
            )
            state["prior_art_gate"] = gate_res
            _emit({
                "type": "prior_art_checked",
                "run_id": run["id"],
                "verdict": gate_res.get("verdict"),
                "verdict_label_zh": gate_res.get("verdict_label_zh"),
                "overall_score": gate_res.get("overall_score"),
                "online_status": (gate_res.get("online_literature") or {}).get("online_status"),
            })
        except Exception:
            pass
    total_budget = float(options.get("total_seconds") or 0)
    global_deadline = (dt.datetime.now().timestamp() + total_budget) if total_budget > 0 else None
    per_role_seconds = float(options.get("max_seconds_per_role") or 240.0)
    _save_state(conn, run["id"], state, "running", run.get("summary"))

    for idx, role in enumerate(seq):
        if role in done_roles:
            continue
        role_cfg = roles.get_role(role)
        route_info = roles.route_role_model(role, llm_cfg)
        now = dt.datetime.now().timestamp()
        remaining_total = (global_deadline - now) if global_deadline else None
        if remaining_total is not None and remaining_total <= 10:
            state["last_error"] = "total wall-clock budget exhausted before role " + role
            _save_state(conn, run["id"], state, "paused", state["last_error"])
            run["state"] = state
            _write_blackboard({**run, "state": state, "status": "paused"})
            _emit({"type": "team_paused", "run_id": run["id"], "role": role, "error": state["last_error"]})
            return {**run, "status": "paused", "error": state["last_error"]}
        step_seconds = per_role_seconds
        if remaining_total is not None:
            step_seconds = min(step_seconds, max(5.0, remaining_total - 2.0))
        prompt = _handoff_prompt(run, role, idx)
        started_iso = utcnow()
        _emit({
            "type": "role_start",
            "run_id": run["id"],
            "step_index": idx + 1,
            "total_roles": len(seq),
            "role": role,
            "title": role_cfg["title"],
            "isolation": role_cfg["isolation"],
            "tier": route_info["tier"],
            "model": route_info["model"],
        })
        try:
            call_kwargs: Dict[str, Any] = {
                "max_tool_rounds": int(options.get("max_tool_rounds") or 6),
                "max_tokens": int(options.get("max_tokens") or 0),
                "max_seconds": step_seconds,
                "role": role,
                "isolation": role_cfg["isolation"],
                "team_run_id": int(run["id"]),
            }
            if on_event is not None or stream:
                call_kwargs["stream"] = bool(stream)
                call_kwargs["on_event"] = (
                    (lambda ev, _r=role: _emit({**ev, "team_role": _r}))
                    if on_event is not None
                    else None
                )
            result = loop_lib.run_agent(conn, prompt, **call_kwargs)
            status = result.get("status") or "unknown"
            summary = result.get("summary") or ""
            step = {
                "role": role,
                "status": status,
                "model": result.get("model") or route_info["model"],
                "session_id": result.get("session_id"),
                "summary": summary,
                "started_at": started_iso,
                "finished_at": utcnow(),
            }
        except Exception as exc:  # keep checkpoint on unexpected errors
            step = {
                "role": role,
                "status": "error",
                "model": route_info["model"],
                "session_id": None,
                "error": f"{type(exc).__name__}: {exc}",
                "summary": "",
                "started_at": started_iso,
                "finished_at": utcnow(),
            }
        steps.append(step)
        state["steps"] = steps
        _save_state(conn, run["id"], state, "running")
        run["state"] = state
        _write_blackboard({**run, "state": state, "status": "running"})
        _emit({
            "type": "role_done",
            "run_id": run["id"],
            "role": role,
            "status": step["status"],
            "model": step.get("model"),
            "session_id": step.get("session_id"),
            "summary_preview": str(step.get("summary") or step.get("error") or "")[:400],
        })
        if step["status"] not in OK_STEP_STATUSES:
            state["last_error"] = f"role {role} ended with status {step['status']}; run paused for resume"
            _save_state(conn, run["id"], state, "paused", state["last_error"])
            run["state"] = state
            _write_blackboard({**run, "state": state, "status": "paused"})
            _emit({"type": "team_paused", "run_id": run["id"], "role": role, "error": state["last_error"]})
            return {**run, "status": "paused", "error": state["last_error"]}
        if role == "steward":
            try:
                sync_res = living_memory.sync_from_db(conn)
                state.setdefault("memory_sync", []).append(sync_res)
                _emit({"type": "memory_synced", "run_id": run["id"], "sync": sync_res})
            except Exception as exc:
                state.setdefault("memory_sync", []).append({"error": str(exc)})
            _save_state(conn, run["id"], state, "running")

    completed = [s for s in steps if s.get("status") in OK_STEP_STATUSES]
    final_summary = completed[-1].get("summary", "") if completed else ""
    state["handoff_count"] = len(completed)
    _save_state(conn, run["id"], state, "completed", final_summary, finished=True)
    run.update({"status": "completed", "state": state, "summary": final_summary})
    _write_blackboard(run)
    _emit({"type": "team_completed", "run_id": run["id"], "summary": final_summary[:1000], "handoff_count": len(completed)})
    return run


def retry_step(
    conn: sqlite3.Connection,
    ident: Any,
    *,
    role_name: Optional[str] = None,
    resume_now: bool = False,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Reset a failed/paused role step in a team run so it can be cleanly re-executed."""
    run_row = _load(conn, ident)
    if not run_row:
        raise ValueError(f"team run not found: {ident}")
    state = run_row["state"]
    steps: List[Dict[str, Any]] = list(state.get("steps") or [])
    target = str(role_name or "").strip().lower() or None
    removed: List[Dict[str, Any]] = []
    kept: List[Dict[str, Any]] = []
    if target:
        for s in steps:
            if str(s.get("role") or "").lower() == target and s.get("status") not in OK_STEP_STATUSES:
                removed.append(s)
            elif str(s.get("role") or "").lower() == target:
                # Explicit retry of a named role drops its previous attempt as well
                removed.append(s)
            else:
                kept.append(s)
    else:
        for s in steps:
            if s.get("status") not in OK_STEP_STATUSES:
                removed.append(s)
            else:
                kept.append(s)
    state["steps"] = kept
    state.pop("last_error", None)
    _save_state(conn, run_row["id"], state, "pending", run_row.get("summary"))
    updated = get_run(conn, run_row["id"]) or {}
    if resume_now:
        return run_existing(conn, run_row["id"], resume=True, on_event=on_event)
    return {
        "ok": True,
        "run_id": run_row["id"],
        "removed_steps": len(removed),
        "remaining_steps": len(kept),
        "run": updated,
    }


def run(conn: sqlite3.Connection, goal: str, roles_seq: Optional[List[str]] = None,
        **kwargs: Any) -> Dict[str, Any]:
    create_keys = {"cipher", "method", "max_tool_rounds", "max_tokens",
                   "max_seconds_per_role", "total_seconds"}
    create_kwargs = {k: v for k, v in kwargs.items() if k in create_keys}
    run_row = create_run(conn, goal, roles_seq, **create_kwargs)
    return run_existing(conn, run_row["id"], resume=False)


def markdown_run(run: Dict[str, Any]) -> str:
    state = run.get("state") or {}
    lines = [
        f"# Team Run #{run.get('id')} `{run.get('slug')}`",
        "",
        f"- 目标：{run.get('goal')}",
        f"- 状态：{run.get('status')}；角色序列：{' -> '.join(state.get('roles') or run.get('roles') or [])}",
        f"- 创建：{run.get('created_at')}；更新：{run.get('updated_at')}",
    ]
    if run.get("summary"):
        lines += ["", "## 最终摘要", "", str(run["summary"])]
    lines += ["", "## 步骤记录", ""]
    for step in state.get("steps") or []:
        lines.append(f"### {step.get('role')} [{step.get('status')}] session={step.get('session_id')}")
        lines.append("")
        lines.append(str(step.get("summary") or step.get("error") or "（无摘要）"))
        lines.append("")
    return "\n".join(lines)
