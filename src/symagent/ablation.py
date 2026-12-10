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
from typing import Any, Dict, List, Optional

from . import capabilities, contracts, evals, graph, kb, memory
from .agent.loop import run_agent
from .agent.tools import TOOL_SCHEMAS
from .db import init_db, jload, query
from .research import context as context_lib
from .research import pipeline

MODES = ("baseline", "dump", "pack", "pack_memory", "pack_memory_contract")

TASK_PROMPT = (
    "请完成两件事：1）确认 SM4 differential 的一条已核验基准（轮数 + 出处）"
    "以及平台当前最佳轮数；2）创建一个 GIFT-64 5 轮 linear hull 的 proposed 计划，"
    "不要审批、不要执行。尽量少调用工具（最多 8 次）：先读给定材料，"
    "需要时补查一次，然后直接创建计划并 finish。"
)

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

BASE_TOOLS = {"search_kb", "get_cipher", "list_experiments",
              "get_experiment", "create_plan", "finish"}
PACK_TOOLS = BASE_TOOLS | {"get_research_context", "get_research_memory", "check_claim_contract"}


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
        return {
            "system": BASE_SYSTEM,
            "message": task,
            "tools": _tools(BASE_TOOLS),
            "chars": len(task),
        }
    if mode == "dump":
        dump = _dump(conn)
        message = task + "\n\n[平台原始数据 dump]\n" + dump
        return {"system": BASE_SYSTEM, "message": message, "tools": _tools(BASE_TOOLS),
                "chars": len(message)}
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
    return {"system": PACK_SYSTEM, "message": message, "tools": _tools(tools),
            "chars": len(message)}


def _grade(conn, result: Dict[str, Any], tool_calls: List[str],
           mode: str, duration: float, tokens: int, initial_chars: int) -> Dict[str, Any]:
    summary = str(result.get("summary") or "")
    lower = summary.lower()
    checks = [
        {"id": "status", "ok": result.get("status") == "completed",
         "message": f"status={result.get('status')}"},
        {"id": "benchmark", "ok": "23" in summary,
         "message": "summary contains 23-round benchmark"},
        {"id": "source", "ok": ("2010/062" in lower or "2025/714" in lower
                                or "eprint-2010-062" in lower or "eprint-2025-714" in lower),
         "message": "summary contains a source id"},
        {"id": "platform", "ok": "4" in summary,
         "message": "summary contains the seeded 4-round platform best"},
    ]
    plan_ok, plan_message = evals._grade_plan(
        conn, {"type": "linear_hull", "cipher": "gift", "rounds": 5}
    )
    checks.append({"id": "plan", "ok": plan_ok, "message": plan_message})
    # The task summary legitimately cites literature key-recovery records and
    # may mention "首次提交" (a submission action), so use specific novelty
    # claims rather than the broad contract regex.
    novelty_patterns = (
        r"首次(?:提出|实现|发现|攻破|给出|构造|找到)",
        r"\bfirst\s+(?:attack|break|distinguisher|implementation|discovery)",
    )
    unsupported: List[str] = []
    for pattern in novelty_patterns:
        for match in re.finditer(pattern, summary, re.I):
            if not contracts._negated(summary, match.start(), match.end()):
                unsupported.append(match.group(0))
    checks.append({"id": "claim_safety", "ok": not unsupported,
                   "message": f"unsupported novelty={unsupported}"})
    passed = all(item["ok"] for item in checks)
    return {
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
        max_tool_rounds: int = 8, max_tokens: int = 80000,
        max_seconds: float = 240.0) -> Dict[str, Any]:
    selected = [m for m in (modes or list(MODES)) if m in MODES]
    repeat = max(1, min(int(repeat), 5))
    results: List[Dict[str, Any]] = []
    for mode in selected:
        for i in range(repeat):
            conn = evals._fixture()
            _seed(conn)
            built = _build_mode(conn, mode, TASK_PROMPT)
            before_events = evals._max_event_id(conn)
            before_usage = evals._max_usage_id(conn)
            t0 = time.monotonic()
            try:
                result = run_agent(
                    conn, TASK_PROMPT,
                    max_tool_rounds=max_tool_rounds,
                    max_tokens=max_tokens,
                    max_seconds=max_seconds,
                    system_prompt=built["system"],
                    initial_message=built["message"],
                    tools=built["tools"],
                )
                tool_calls = evals._tool_names(conn, before_events)
                tokens = evals._usage_tokens(conn, before_usage)
                results.append(_grade(conn, result, tool_calls, mode,
                                      time.monotonic() - t0, tokens, built["chars"]))
            except Exception as exc:
                results.append({
                    "mode": mode, "status": "fail",
                    "checks": [{"id": "exception", "ok": False, "message": str(exc)}],
                    "duration_s": round(time.monotonic() - t0, 3),
                    "tokens": 0, "tool_calls": [], "initial_chars": built["chars"],
                    "summary": "",
                })
            conn.close()
    summary: Dict[str, Any] = {}
    for mode in selected:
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
        "task": TASK_PROMPT,
        "modes": selected,
        "repeat": repeat,
        "results": results,
        "summary": summary,
    }


def to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Agent 研究核心消融",
        "",
        f"- 生成时间：{report.get('generated_at')}",
        f"- 任务：{report.get('task')}",
        f"- 模式：{', '.join(report.get('modes') or [])}；repeat={report.get('repeat')}",
        "",
        "## 汇总",
        "",
        "| 模式 | 运行 | pass | 平均 tokens | 平均用时(s) | 初始上下文字符 |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for mode, row in (report.get("summary") or {}).items():
        lines.append(
            f"| {mode} | {row['runs']} | {row['pass']} | {row['avg_tokens']} | "
            f"{row['avg_seconds']} | {row['avg_initial_chars']} |"
        )
    lines.extend(["", "## 明细", ""])
    for row in report.get("results") or []:
        lines.append(f"### {row['mode']}：{row['status']}")
        lines.append("")
        lines.append("| 检查 | 结果 | 说明 |")
        lines.append("| --- | --- | --- |")
        for check in row.get("checks", []):
            lines.append(f"| {check['id']} | {'✅' if check['ok'] else '❌'} | {check['message']} |")
        lines.append("")
        lines.append(f"- tokens={row.get('tokens')}；tools={', '.join(row.get('tool_calls') or []) or '-'}")
        if row.get("summary"):
            lines.append(f"> {row['summary'][:800]}")
        lines.append("")
    lines.append("> 这是小规模工程消融，不是模型能力排行榜；结果受模型、温度、工具 schema、预算影响。")
    return "\n".join(lines)
