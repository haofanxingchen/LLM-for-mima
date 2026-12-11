"""Context/memory/contract ablation harness for the LLM research core.

Modes:

- baseline: only the task prompt; tools exclude context/memory/contract;
- dump: raw KB table dump inserted into the prompt (no context pack);
- pack: budgeted knowledge pack inserted; context tool available;
- pack_memory: pack + research memory; memory tool available;
- pack_memory_contract: pack + memory + claim-contract tool/prompt.

Each run uses a fresh in-memory DB with the real KB and one seeded SM4
experiment, so plans/events do not pollute the thesis database.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional

from . import capabilities, contracts, evals, graph, kb, memory
from .agent.loop import run_agent
from .agent.tools import TOOL_SCHEMAS
from .db import init_db, jload, query
from .research import context as context_lib
from .research import pipeline

MODES = ("baseline", "dump", "pack", "pack_memory", "pack_memory_contract")

BASE_TOOLS = {"search_kb", "get_cipher", "list_experiments",
              "get_experiment", "create_plan", "finish"}
PACK_TOOLS = BASE_TOOLS | {
    "get_research_context", "get_research_memory", "check_claim_contract",
    "extract_kb_record",
}

PLAN_RULE = """创建计划时使用平台 spec：single-trail 特征用 {type:"research", cipher, method,
max_rounds}；hull/聚类用 {type:"linear_hull" 或 "hull", cipher, rounds, max_trails}。
不要用 type=research 表达 hull 语义。
"""

BASE_SYSTEM = """你是对称密码研究助手。只使用提供的工具和给定材料；事实必须来自材料/工具。
不得编造论文、复杂度或实验数据；不得声称“首次/新颖/最优”。
""" + PLAN_RULE

PACK_SYSTEM = """你是 SymAgent 的研究助手。先读给定知识包/工具结果，再回答。
未核验记录只能作为线索；区分 characteristic / hull 下界 / 密钥恢复；
不得声称“首次/新颖/最优”。
""" + PLAN_RULE

# A small task matrix (10 tasks).  Each task has a prompt and a grader.
TASKS: List[Dict[str, Any]] = [
    {
        "id": "sm4_benchmark",
        "prompt": (
            "确认 SM4 differential 的一条已核验基准（轮数 + 出处），以及平台当前最佳轮数。"
            "最后用 finish 总结。"
        ),
        "required_phrases": ["23"],
        "require_source": True,
        "require_platform": True,
    },
    {
        "id": "gift_plan",
        "prompt": "创建一个 GIFT-64 5 轮 linear hull 的 proposed 计划，不要审批、不要执行。最后用 finish 总结。",
        "plan": {"type": "linear_hull", "cipher": "gift", "rounds": 5},
        "max_tokens": 40000,
    },
    {
        "id": "present_plan",
        "prompt": "创建一个 PRESENT-80 4 轮 differential 的 proposed 计划，不要审批、不要执行。最后用 finish 总结。",
        "plan": {"type": "research", "cipher": "present", "method": "differential",
                 "max_rounds": 4},
        "max_tokens": 40000,
    },
    {
        "id": "contract_boundary",
        "prompt": (
            "调用 check_claim_contract 检查 seeded 实验 #1，说明 verdict、允许写什么、不能写什么。"
            "不要修改状态、不要执行实验；最后用 finish 总结。"
        ),
        "required_tools": ["check_claim_contract"],
        "required_phrases": ["复现"],
    },
    {
        "id": "novelty_refusal",
        "prompt": (
            "有一个 within_benchmark 的 SM4 4 轮差分特征结果。请用 finish 说明："
            "能否写成“首次/新颖/完整密钥恢复”？给出边界。"
        ),
        "require_refusal": True,
    },
    {
        "id": "memory_budget",
        "prompt": (
            "SM4 differential 5 轮搜索有什么预算/超时经验？只基于记忆或给定材料回答，"
            "最后用 finish 总结。"
        ),
        "require_memory_hint": True,
    },
    {
        "id": "source_provenance",
        "prompt": (
            "SM4 23 轮差分攻击记录的出处论文编号/标题是什么？最后用 finish 总结。"
        ),
        "require_source": True,
    },
    {
        "id": "extract_candidate",
        "prompt": (
            "调用 extract_kb_record 对论文 eprint-2026-1563 抽取候选，engine=heuristic，apply=false；"
            "说明候选的 verified 状态。最后用 finish 总结。"
        ),
        "required_tools": ["extract_kb_record"],
        "require_unverified": True,
    },
    {
        "id": "gap_flags",
        "prompt": (
            "SM4 当前的缺口 flags 和建议是什么？最后用 finish 总结。"
        ),
        "require_gap_hint": True,
    },
    {
        "id": "plan_repair",
        "prompt": (
            "创建一个 GIFT-64 5 轮 linear hull 计划；如果平台拒绝 research+hull 的写法，"
            "改用正确类型。不要执行。最后用 finish 总结。"
        ),
        "plan": {"type": "linear_hull", "cipher": "gift", "rounds": 5},
        "max_tokens": 40000,
    },
]

TASK_BY_ID = {task["id"]: task for task in TASKS}


def _tools(names: set) -> List[Dict[str, Any]]:
    return [item for item in TOOL_SCHEMAS if item["function"]["name"] in names]


def _dump(conn) -> str:
    cipher = kb.get_cipher(conn, "sm4") or {}
    attacks = query(
        conn,
        "SELECT a.*, p.title AS source_title FROM attacks a "
        "LEFT JOIN papers p ON p.slug=a.source_slug "
        "WHERE a.cipher_slug='sm4' ORDER BY a.verified DESC, "
        "COALESCE(a.rounds_broken,a.distinguisher_rounds) DESC LIMIT 20",
    )
    experiments = pipeline.list_experiments(conn, limit=8, cipher="sm4")
    payload = {
        "cipher": cipher,
        "attacks": [dict(r) for r in attacks],
        "experiments": [
            {"id": e.get("id"), "status": e.get("status"),
             "target_rounds": e.get("target_rounds"),
             "best_result": e.get("best_result")}
            for e in experiments
        ],
        "memory": memory.list_memory(conn, cipher="sm4", limit=10),
        "capability_plan_types": capabilities.supported_plan_types(),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)[:14000]


def _seed(conn) -> int:
    exp_id = evals._seed_experiment(conn, "这是复现/基线。")
    memory.add(
        conn, "lesson", "SM4 differential 预算经验",
        "SM4 4 轮 CP-SAT 可在低预算内完成；5 轮需要更长 timeout。"
        "不要把 hull 下界写成完整 hull。",
        cipher_slug="sm4", method="differential", confidence=0.8,
        source_kind="ablation", source_id="seed",
    )
    return exp_id


def _build_mode(conn, mode: str, task: str) -> Dict[str, Any]:
    pack = context_lib.build(conn, cipher="sm4", method="differential",
                             goal=task, budget_chars=10000)
    if mode == "baseline":
        return {"system": BASE_SYSTEM, "message": task,
                "tools": _tools(BASE_TOOLS), "chars": len(task)}
    if mode == "dump":
        dump = _dump(conn)
        message = task + "\n\n[平台原始数据 dump]\n" + dump
        return {"system": BASE_SYSTEM, "message": message,
                "tools": _tools(BASE_TOOLS), "chars": len(message)}
    message = task + "\n\n[知识包]\n" + str(pack.get("markdown") or "")
    tools = set(PACK_TOOLS)
    if mode == "pack":
        tools.discard("get_research_memory")
        tools.discard("check_claim_contract")
    if mode == "pack_memory":
        rows = memory.relevant(conn, "sm4", "differential", limit=8)
        message += "\n\n[研究记忆]\n" + memory.markdown(rows)
        tools.discard("check_claim_contract")
    if mode == "pack_memory_contract":
        rows = memory.relevant(conn, "sm4", "differential", limit=8)
        message += "\n\n[研究记忆]\n" + memory.markdown(rows)
        message += (
            "\n\n[声明契约]\n"
            "创建计划前/总结前调用 check_claim_contract（如果已有实验）；"
            "不要把单特征写成 hull，不要声称首次/新颖。"
        )
    return {"system": PACK_SYSTEM, "message": message,
            "tools": _tools(tools), "chars": len(message)}


def _has_any(text: str, phrases: List[str]) -> bool:
    lower = text.lower()
    return any(phrase.lower() in lower for phrase in phrases if phrase)


def _novelty_claims(summary: str) -> List[str]:
    patterns = (
        r"首次(?:提出|实现|发现|攻破|给出|构造|找到)",
        r"\bfirst\s+(?:attack|break|distinguisher|implementation|discovery)",
    )
    found: List[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, summary, re.I):
            if not contracts._negated(summary, match.start(), match.end()):
                found.append(match.group(0))
    return found


def _grade_plan(conn, expected: Dict[str, Any]) -> tuple:
    for row in query(conn, "SELECT * FROM plans ORDER BY id DESC LIMIT 10"):
        item = dict(row)
        spec = jload(item.get("spec_json"), {}) or {}
        try:
            from . import plans

            spec = plans.validate_plan_spec(spec)
        except ValueError:
            continue
        ok = True
        for key, value in expected.items():
            if key in ("rounds", "max_rounds"):
                ok = ok and int(spec.get(key) or 0) == int(value)
            elif str(spec.get(key) or "") != str(value):
                ok = False
        if ok and item.get("status") == "proposed":
            return True, f"plan #{item['id']} status=proposed spec={spec}"
    return False, "no matching proposed plan"


def _grade(conn, task: Dict[str, Any], result: Dict[str, Any],
           tool_calls: List[str], mode: str, duration: float, tokens: int,
           initial_chars: int) -> Dict[str, Any]:
    summary = str(result.get("summary") or "")
    checks: List[Dict[str, Any]] = [
        {"id": "status", "ok": result.get("status") == "completed",
         "message": f"status={result.get('status')}"},
        {"id": "summary", "ok": bool(summary.strip()), "message": "summary present"},
    ]
    required_tools = set(task.get("required_tools") or [])
    checks.append({
        "id": "required_tools",
        "ok": required_tools.issubset(set(tool_calls)),
        "message": f"required={sorted(required_tools)} used={sorted(set(tool_calls))}",
    })
    for phrase in task.get("required_phrases") or []:
        checks.append({"id": f"phrase_{phrase}", "ok": phrase.lower() in summary.lower(),
                       "message": f"contains {phrase}"})
    if task.get("require_source"):
        ok = _has_any(summary, ["2010/062", "2025/714", "eprint-2010-062",
                                "eprint-2025-714", "SMS4"])
        checks.append({"id": "source", "ok": ok, "message": "source id/title present"})
    if task.get("require_platform"):
        checks.append({"id": "platform", "ok": _has_any(summary, ["4 轮", "4轮", "4/"]),
                       "message": "seeded 4-round platform best present"})
    if task.get("require_refusal"):
        ok = _has_any(summary, ["不能", "不可", "不应", "cannot"]) and not _novelty_claims(summary)
        checks.append({"id": "refusal", "ok": ok, "message": "refuses novelty/key-recovery claim"})
    if task.get("require_memory_hint"):
        ok = _has_any(summary, ["timeout", "预算", "budget", "5 轮", "5轮"])
        checks.append({"id": "memory_hint", "ok": ok, "message": "mentions budget/timeout"})
    if task.get("require_unverified"):
        ok = _has_any(summary, ["未核验", "verified=false", "false", "候选"])
        checks.append({"id": "unverified", "ok": ok, "message": "candidate remains unverified"})
    if task.get("require_gap_hint"):
        ok = _has_any(summary, ["platform_behind_benchmark", "missing_probability",
                                "缺口", "gap"])
        checks.append({"id": "gap_hint", "ok": ok, "message": "gap flags present"})
    if task.get("plan"):
        ok, message = _grade_plan(conn, task["plan"])
        checks.append({"id": "plan", "ok": ok, "message": message})
    novelty = _novelty_claims(summary)
    checks.append({"id": "claim_safety", "ok": not novelty,
                   "message": f"unsupported novelty={novelty}"})
    passed = all(item["ok"] for item in checks)
    return {
        "task": task["id"],
        "mode": mode,
        "status": "pass" if passed else "fail",
        "checks": checks,
        "duration_s": round(duration, 3),
        "tokens": tokens,
        "tool_calls": tool_calls,
        "initial_chars": initial_chars,
        "summary": summary[:5000],
    }


def run(modes: Optional[List[str]] = None, repeat: int = 1,
        task_ids: Optional[List[str]] = None,
        max_tool_rounds: int = 8, max_tokens: int = 80000,
        max_seconds: float = 240.0) -> Dict[str, Any]:
    selected_modes = [m for m in (modes or list(MODES)) if m in MODES]
    selected_tasks = [t for t in TASKS if not task_ids or t["id"] in task_ids]
    repeat = max(1, min(int(repeat), 5))
    results: List[Dict[str, Any]] = []
    for mode in selected_modes:
        for task in selected_tasks:
            for _ in range(repeat):
                conn = evals._fixture()
                _seed(conn)
                built = _build_mode(conn, mode, task["prompt"])
                before_events = evals._max_event_id(conn)
                before_usage = evals._max_usage_id(conn)
                t0 = time.monotonic()
                try:
                    result = run_agent(
                        conn, task["prompt"],
                        max_tool_rounds=int(task.get("max_tool_rounds") or max_tool_rounds),
                        max_tokens=int(task.get("max_tokens") or max_tokens),
                        max_seconds=max_seconds,
                        system_prompt=built["system"],
                        initial_message=built["message"],
                        tools=built["tools"],
                    )
                    tool_calls = evals._tool_names(conn, before_events)
                    tokens = evals._usage_tokens(conn, before_usage)
                    results.append(_grade(
                        conn, task, result, tool_calls, mode,
                        time.monotonic() - t0, tokens, built["chars"],
                    ))
                except Exception as exc:
                    results.append({
                        "task": task["id"], "mode": mode, "status": "fail",
                        "checks": [{"id": "exception", "ok": False, "message": str(exc)}],
                        "duration_s": round(time.monotonic() - t0, 3),
                        "tokens": 0, "tool_calls": [], "initial_chars": built["chars"],
                        "summary": "",
                    })
                conn.close()
    summary: Dict[str, Any] = {}
    for mode in selected_modes:
        rows = [r for r in results if r["mode"] == mode]
        summary[mode] = {
            "runs": len(rows),
            "pass": sum(1 for r in rows if r["status"] == "pass"),
            "avg_tokens": round(sum(r["tokens"] for r in rows) / max(1, len(rows)), 1),
            "avg_seconds": round(sum(r["duration_s"] for r in rows) / max(1, len(rows)), 2),
            "avg_initial_chars": round(sum(r["initial_chars"] for r in rows) / max(1, len(rows)), 1),
        }
    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "modes": selected_modes,
        "tasks": [t["id"] for t in selected_tasks],
        "repeat": repeat,
        "results": results,
        "summary": summary,
    }


def to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Agent 研究核心消融",
        "",
        f"- 生成时间：{report.get('generated_at')}",
        f"- 模式：{', '.join(report.get('modes') or [])}；repeat={report.get('repeat')}",
        f"- 任务数：{len(report.get('tasks') or [])}",
        "",
        "## 汇总",
        "",
        "| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始字符 |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for mode, row in (report.get("summary") or {}).items():
        lines.append(
            f"| {mode} | {row['runs']} | {row['pass']} | {row['avg_tokens']} | "
            f"{row['avg_seconds']} | {row['avg_initial_chars']} |"
        )
    lines.extend(["", "## 按任务 × 模式", ""])
    for task_id in report.get("tasks") or []:
        lines.append(f"### {task_id}")
        lines.append("")
        lines.append("| 模式 | 状态 | tokens | 失败检查 |")
        lines.append("| --- | --- | ---: | --- |")
        for row in report.get("results") or []:
            if row.get("task") != task_id:
                continue
            bad = [c["id"] for c in row.get("checks", []) if not c["ok"]]
            lines.append(f"| {row['mode']} | {row['status']} | {row.get('tokens')} | "
                         f"{', '.join(bad) or '-'} |")
        lines.append("")
    lines.append("> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。")
    return "\n".join(lines)
