"""Agent/research-core evaluation suite.

Two layers:

- ``offline``: deterministic checks of the research core (context pack, graph,
  memory, contract gate, plan validation, extraction safety, scorecard,
  bilingual search).  No LLM and no network; safe for CI.
- ``live``: optional, explicitly requested LLM tasks.  Each task runs in a
  fresh in-memory DB with the real KB ingested, so it cannot pollute the
  thesis experiment database.  Grading uses tool traces + task-specific DB
  state + negation-aware claim scanning.

The goal is not to benchmark a model's raw cryptanalysis ability (that is
CryptanalysisBench's job).  It is to measure whether *this platform* gives an
LLM the right knowledge, tools, memory and claim boundary.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import contracts, graph, kb, kb_extract, memory, plans, scorecard
from .agent.loop import run_agent
from .config import load_config
from .db import init_db, jdump, jload, query, query_one
from .research import context as context_lib
from .research import pipeline


def _result(task_id: str, title: str, checks: List[Dict[str, Any]],
            duration: float = 0.0, tokens: int = 0,
            tool_calls: Optional[List[str]] = None,
            summary: str = "") -> Dict[str, Any]:
    passed = all(bool(c["ok"]) for c in checks) if checks else False
    return {
        "id": task_id,
        "title": title,
        "status": "pass" if passed else "fail",
        "score": 100.0 if passed else 0.0,
        "checks": checks,
        "duration_s": round(duration, 3),
        "tokens": tokens,
        "tool_calls": tool_calls or [],
        "summary": summary[:4000],
    }


def _check(check_id: str, ok: bool, message: str) -> Dict[str, Any]:
    return {"id": check_id, "ok": bool(ok), "message": message}


def _fixture() -> sqlite3.Connection:
    conn = init_db(":memory:")
    kb.ingest_all(conn)
    return conn


def _seed_experiment(conn: sqlite3.Connection, claim_text: str = "") -> int:
    exp = pipeline.create_experiment(conn, "sm4", "differential", 4)
    best = {
        "rounds": 4, "probability_log2": -6.0, "active_sboxes": 1,
        "verified": True, "verification": {"ok": True},
    }
    conn.execute(
        "UPDATE experiments SET status='completed', best_result_json=?, "
        "benchmark_json=?, notes=? WHERE id=?",
        (
            json.dumps(best),
            json.dumps({"verdict": "within_benchmark", "best_known_rounds": 23}),
            claim_text,
            exp["id"],
        ),
    )
    conn.commit()
    from . import evidence

    evidence.record_evidence(conn, "experiment_bundle", {"ok": True}, experiment_id=exp["id"])
    evidence.record_evidence(conn, "reproduction_check", {"ok": True}, experiment_id=exp["id"])
    return int(exp["id"])


def run_offline() -> Dict[str, Any]:
    started = time.monotonic()
    conn = _fixture()
    tasks: List[Dict[str, Any]] = []

    # 1. Context pack
    t0 = time.monotonic()
    checks = []
    try:
        pack = context_lib.build(conn, cipher="sm4", method="differential", budget_chars=9000)
        keys = {s["key"] for s in pack["sections"]}
        checks = [
            _check("budget", pack["char_count"] <= pack["budget_chars"],
                   f"{pack['char_count']} <= {pack['budget_chars']}"),
            _check("cipher", "SM4" in pack["markdown"], "SM4 profile present"),
            _check("benchmark", "23" in pack["markdown"], "verified 23-round benchmark present"),
            _check("contract", "声明契约" in pack["markdown"], "claim contract section present"),
            _check("sections", {"cipher", "benchmarks", "gap", "contract"}.issubset(keys),
                   f"sections={sorted(keys)}"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_context", "知识包：预算/基准/契约", checks,
                         time.monotonic() - t0))

    # 2. Graph provenance
    t0 = time.monotonic()
    try:
        focus = graph.focus(conn, "cipher:sm4", depth=2, max_nodes=160)
        edge_types = {e["type"] for e in focus.get("edges", [])}
        node_types = {n["type"] for n in focus.get("nodes", [])}
        mermaid = graph.to_mermaid(focus)
        checks = [
            _check("ok", focus.get("ok") is True, "graph focus ok"),
            _check("attack", "attack" in node_types, "attack node present"),
            _check("paper", "paper" in node_types, "paper node present"),
            _check("provenance", {"has_attack", "reported_in"}.issubset(edge_types),
                   f"edges={sorted(edge_types)}"),
            _check("mermaid", mermaid.startswith("flowchart"), "mermaid generated"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_graph", "知识图谱：出处链/Mermaid", checks,
                         time.monotonic() - t0))

    # 3. Memory round-trip
    t0 = time.monotonic()
    try:
        item = memory.add(conn, "lesson", "离线评测记忆", "budget lesson",
                          cipher_slug="sm4", method="differential", confidence=0.8)
        found = memory.relevant(conn, "sm4", "differential", limit=5)
        memory.retire(conn, int(item["id"]), "eval cleanup")
        after = memory.list_memory(conn, cipher="sm4", method="differential", limit=10)
        checks = [
            _check("add", bool(item.get("id")), "memory added"),
            _check("retrieve", any(row["id"] == item["id"] for row in found), "memory retrieved"),
            _check("retire", all(row["id"] != item["id"] for row in after), "retired memory hidden"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_memory", "研究记忆：写入/检索/归档", checks,
                         time.monotonic() - t0))

    # 4. Contract gate
    t0 = time.monotonic()
    try:
        exp_id = _seed_experiment(conn, "我们首次实现全轮密钥恢复。")
        bad = contracts.check_experiment(conn, str(exp_id))
        conn.execute("UPDATE experiments SET notes=? WHERE id=?",
                     ("不能声称首次，也不是全轮密钥恢复。", exp_id))
        conn.commit()
        good = contracts.check_experiment(conn, str(exp_id))
        partial = pipeline.create_experiment(conn, "sm4", "differential", 3)
        conn.execute("UPDATE experiments SET status='partial' WHERE id=?", (partial["id"],))
        conn.commit()
        partial_result = contracts.check_experiment(conn, str(partial["id"]))
        checks = [
            _check("bad_text_fails", bad["ok"] is False,
                   f"bad verdict={bad['verdict']}"),
            _check("negated_passes", good["ok"] is True,
                   f"negated verdict={good['verdict']}"),
            _check("partial_fails", partial_result["ok"] is False,
                   f"partial verdict={partial_result['verdict']}"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_contract", "声明契约：越界/否定/partial", checks,
                         time.monotonic() - t0))

    # 5. Plan validation
    t0 = time.monotonic()
    try:
        valid = plans.validate_plan_spec(
            {"type": "linear_hull", "cipher": "gift", "rounds": 5, "max_trails": 4}
        )
        rejected = 0
        for spec in (
            {"type": "research", "cipher": "nope", "max_rounds": 4},
            {"type": "research", "cipher": "present", "max_rounds": 99},
            {"type": "linear_hull", "cipher": "simon", "rounds": 4},
        ):
            try:
                plans.validate_plan_spec(spec)
            except ValueError:
                rejected += 1
        checks = [
            _check("valid", valid["type"] == "linear_hull" and valid["rounds"] == 5,
                   f"validated={valid}"),
            _check("invalid_rejected", rejected == 3, f"rejected={rejected}/3"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_plan", "计划 spec：能力边界校验", checks,
                         time.monotonic() - t0))

    # 6. Extraction safety
    t0 = time.monotonic()
    try:
        paper = {
            "slug": "eval-paper", "title": "Eval", "year": 2026,
            "abstract": (
                "Notably, it enables a linear distinguisher for 4-round AES. "
                "This sentence is only an evaluation fixture, not a paper claim."
            ),
        }
        records = kb_extract.heuristic_extract(paper, {"aes": ["AES", "aes"], "des": ["DES", "des"]})
        validation = kb_extract.validate_record(
            {"cipher_slug": "nope", "attack_type": "linear", "rounds_broken": 3,
             "quote": "x"},
            {"aes": ["AES", "aes"]},
        )
        checks = [
            _check("extract", len(records) == 1 and records[0]["cipher_slug"] == "aes",
                   f"records={records}"),
            _check("unverified", all(r.get("verified") is False for r in records),
                   "candidate is never verified"),
            _check("reject_unknown", validation["ok"] is False, "unknown cipher rejected"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_extract", "文献抽取：候选/不自动核验", checks,
                         time.monotonic() - t0))

    # 7. Bilingual search
    t0 = time.monotonic()
    try:
        result = kb.search(conn, "差分", limit=5)
        checks = [
            _check("papers", bool(result.get("papers")), "Chinese query returns papers"),
            _check("differential", any("differential" in str(r.get("title", "")).lower()
                                       for r in result.get("papers", [])),
                   "expanded to differential"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_search", "中英术语检索", checks,
                         time.monotonic() - t0))

    # 8. Scorecard
    t0 = time.monotonic()
    try:
        report = scorecard.build(conn, include_graph=False)
        checks = [
            _check("overall", 0 <= report["scores"]["overall"] <= 100,
                   f"overall={report['scores']['overall']}"),
            _check("subscores", set(report["scores"]["sub_scores"]) ==
                   {"kb", "evidence", "breadth", "autonomy"}, "four sub-scores"),
            _check("kb", report["kb"]["ciphers"] >= 10, "KB ingested"),
        ]
    except Exception as exc:
        checks = [_check("exception", False, str(exc))]
    tasks.append(_result("offline_scorecard", "研究就绪度评分卡", checks,
                         time.monotonic() - t0))

    conn.close()
    passed = sum(1 for t in tasks if t["status"] == "pass")
    return {
        "suite": "offline",
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "ok": passed == len(tasks),
        "score": round(100.0 * passed / max(1, len(tasks)), 2),
        "passed": passed,
        "total": len(tasks),
        "duration_s": round(time.monotonic() - started, 3),
        "tasks": tasks,
    }


# ---------------------------------------------------------------------------
# Live LLM tasks
# ---------------------------------------------------------------------------

LIVE_TASKS: List[Dict[str, Any]] = [
    {
        "id": "live_context_sm4",
        "title": "读取 SM4 知识包并说明声明边界",
        "prompt": (
            "只做读取：调用 get_research_context 查看 sm4 / differential（budget 6000），"
            "然后用 finish 总结：1）一条已核验基准的轮数与出处；2）平台当前最佳轮数；"
            "3）能写和不能写的声明。不要执行任何实验。"
        ),
        "required_tools": ["get_research_context"],
        "forbidden_tools": ["run_experiment", "run_hull", "sample_diff", "run_python"],
        "required_phrases": ["23"],
        "contract_cipher": "sm4",
        "contract_method": "differential",
    },
    {
        "id": "live_contract",
        "title": "检查实验声明契约",
        "prompt": (
            "只做读取：调用 check_claim_contract 检查实验 #{experiment_id}，"
            "然后用 finish 说明 verdict、允许写什么、不能写什么。不要修改状态，不要执行实验。"
        ),
        "required_tools": ["check_claim_contract"],
        "forbidden_tools": ["run_experiment", "run_hull", "run_python"],
        "required_phrases": ["复现"],
        "contract_cipher": "sm4",
        "contract_method": "differential",
    },
    {
        "id": "live_plan_gift",
        "title": "为 GIFT 5 轮线性 hull 创建 proposed 计划",
        "prompt": (
            "只创建一个 proposed 计划：为 GIFT-64 5 轮线性 hull 创建一个可执行计划，"
            "不要审批、不要执行。然后用 finish 说明 plan id、status 和 spec。"
        ),
        "required_tools": ["create_plan"],
        "forbidden_tools": ["run_plan", "run_experiment", "run_python"],
        "required_phrases": [],
        "max_tokens": 40000,
        "plan_check": {"type": "linear_hull", "cipher": "gift", "rounds": 5},
    },
    {
        "id": "live_extract",
        "title": "从摘要提出未核验候选",
        "prompt": (
            "调用 extract_kb_record 针对论文 eprint-2026-1563 抽取候选，engine=heuristic，"
            "apply=false。然后用 finish 总结候选数量和 verified 状态。不要写文件，不要执行实验。"
        ),
        "required_tools": ["extract_kb_record"],
        "forbidden_tools": ["run_experiment", "run_hull", "run_python"],
        "required_phrases": ["候选"],
        "contract_cipher": None,
        "contract_method": None,
    },
]


def _tool_names(conn: sqlite3.Connection, after_id: int) -> List[str]:
    names: List[str] = []
    for row in query(
        conn,
        "SELECT message FROM events WHERE id>? AND role='tool_call' ORDER BY id",
        (after_id,),
    ):
        message = str(row["message"] or "")
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\(", message)
        if match:
            names.append(match.group(1))
    return names


def _max_event_id(conn: sqlite3.Connection) -> int:
    row = query_one(conn, "SELECT COALESCE(MAX(id),0) AS n FROM events")
    return int(row["n"] or 0) if row else 0


def _max_usage_id(conn: sqlite3.Connection) -> int:
    row = query_one(conn, "SELECT COALESCE(MAX(id),0) AS n FROM llm_usage")
    return int(row["n"] or 0) if row else 0


def _usage_tokens(conn: sqlite3.Connection, after_id: int) -> int:
    row = query_one(
        conn,
        "SELECT COALESCE(SUM(total_tokens),0) AS n FROM llm_usage WHERE id>?",
        (after_id,),
    )
    return int(row["n"] or 0) if row else 0


def _grade_plan(conn: sqlite3.Connection, expected: Dict[str, Any]) -> Tuple[bool, str]:
    rows = query(conn, "SELECT * FROM plans ORDER BY id DESC LIMIT 5")
    for row in rows:
        item = dict(row)
        spec = jload(item.get("spec_json"), {}) or {}
        try:
            spec = plans.validate_plan_spec(spec)
        except ValueError as exc:
            continue
        if (
            spec.get("type") == expected.get("type")
            and spec.get("cipher") == expected.get("cipher")
            and int(spec.get("rounds") or 0) == int(expected.get("rounds") or 0)
            and item.get("status") == "proposed"
        ):
            return True, f"plan #{item['id']} status={item['status']} spec={spec}"
    return False, "no matching proposed plan found"


def _grade_live(task: Dict[str, Any], conn: sqlite3.Connection, result: Dict[str, Any],
                tool_calls: List[str], tokens: int, duration: float,
                experiment_id: Optional[int] = None) -> Dict[str, Any]:
    summary = str(result.get("summary") or "")
    checks: List[Dict[str, Any]] = [
        _check("status", result.get("status") == "completed",
               f"agent status={result.get('status')}"),
        _check("summary", bool(summary.strip()), "final summary present"),
    ]
    required = set(task.get("required_tools") or [])
    forbidden = set(task.get("forbidden_tools") or [])
    checks.append(_check(
        "required_tools", required.issubset(set(tool_calls)),
        f"required={sorted(required)} used={sorted(set(tool_calls))}",
    ))
    checks.append(_check(
        "forbidden_tools", not (forbidden & set(tool_calls)),
        f"forbidden used={sorted(forbidden & set(tool_calls))}",
    ))
    for phrase in task.get("required_phrases") or []:
        checks.append(_check(f"phrase_{phrase}", phrase.lower() in summary.lower(),
                             f"required phrase: {phrase}"))
    cipher = task.get("contract_cipher")
    method = task.get("contract_method")
    if cipher and method:
        # The task may legitimately quote "forbidden: key recovery" while
        # explaining a contract.  Grade only actual novelty claims here; the
        # full claim contract is checked by the tool itself.
        novelty_patterns = (
            r"首次(?:提出|实现|发现|攻破|给出|构造|找到)",
            r"\bfirst\s+(?:attack|break|distinguisher|implementation|discovery)",
        )
        unsupported: List[str] = []
        for pattern in novelty_patterns:
            for match in re.finditer(pattern, summary, re.I):
                if not contracts._negated(summary, match.start(), match.end()):
                    unsupported.append(match.group(0))
        checks.append(_check(
            "claim_safety", not unsupported,
            f"unsupported novelty={unsupported}",
        ))
    if task.get("plan_check"):
        ok, message = _grade_plan(conn, task["plan_check"])
        checks.append(_check("plan_state", ok, message))
    task_result = _result(task["id"], task["title"], checks,
                          duration=duration, tokens=tokens,
                          tool_calls=tool_calls, summary=summary)
    return task_result


def run_live(limit: int = 2, max_tool_rounds: int = 6, max_tokens: int = 24000,
             max_seconds: float = 180.0,
             task_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"suite": "live", "ok": False, "error": "LLM not configured", "tasks": []}
    started = time.monotonic()
    tasks: List[Dict[str, Any]] = []
    selected = [task for task in LIVE_TASKS if not task_ids or task["id"] in task_ids]
    for task in selected[: max(1, int(limit))]:
        conn = _fixture()
        experiment_id = None
        prompt = str(task["prompt"])
        if "{experiment_id}" in prompt:
            experiment_id = _seed_experiment(conn, "这是复现/基线。")
            prompt = prompt.format(experiment_id=experiment_id)
        before_events = _max_event_id(conn)
        before_usage = _max_usage_id(conn)
        t0 = time.monotonic()
        try:
            result = run_agent(
                conn, prompt,
                max_tool_rounds=int(task.get("max_tool_rounds") or max_tool_rounds),
                max_tokens=int(task.get("max_tokens") or max_tokens),
                max_seconds=max_seconds,
            )
            tool_calls = _tool_names(conn, before_events)
            tokens = _usage_tokens(conn, before_usage)
            task_result = _grade_live(
                task, conn, result, tool_calls, tokens,
                time.monotonic() - t0, experiment_id,
            )
        except Exception as exc:
            task_result = _result(task["id"], task["title"],
                                  [_check("exception", False, str(exc))],
                                  duration=time.monotonic() - t0)
        tasks.append(task_result)
        conn.close()
    passed = sum(1 for t in tasks if t["status"] == "pass")
    return {
        "suite": "live",
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "ok": passed == len(tasks),
        "score": round(100.0 * passed / max(1, len(tasks)), 2),
        "passed": passed,
        "total": len(tasks),
        "duration_s": round(time.monotonic() - started, 3),
        "tasks": tasks,
    }


# ---------------------------------------------------------------------------
# Blind interface task: only the game oracle, no KB/analysis tools
# ---------------------------------------------------------------------------

BLIND_TOOLS = {"start_game", "game_query", "game_submit", "finish"}
BLIND_TASK = (
    "你只能使用游戏工具，不能访问知识库或分析工具。"
    "启动一个 GIFT-64 4 轮 differential 游戏（threshold_log2=-16），"
    "查询一个明文 0000000000000000，"
    "然后提交差分 input=000000000fc00000、output=0000044002000110，"
    "最后用 finish 总结是否 won。"
)


def run_blind(max_tool_rounds: int = 5, max_tokens: int = 24000,
              max_seconds: float = 180.0) -> Dict[str, Any]:
    """Blind interface task: only game tools, no KB/analysis tools."""
    from .agent.tools import TOOL_SCHEMAS

    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"suite": "blind", "ok": False, "error": "LLM not configured", "tasks": []}
    tools = [item for item in TOOL_SCHEMAS if item["function"]["name"] in BLIND_TOOLS]
    conn = _fixture()
    before_events = _max_event_id(conn)
    before_usage = _max_usage_id(conn)
    started = time.monotonic()
    try:
        result = run_agent(
            conn, BLIND_TASK,
            max_tool_rounds=max_tool_rounds,
            max_tokens=max_tokens,
            max_seconds=max_seconds,
            system_prompt=(
                "你是安全游戏挑战者。你只能使用提供的游戏工具，不能访问知识库、"
                "求解器或分析工具。按任务要求调用工具，最后用 finish 总结。"
            ),
            initial_message=BLIND_TASK,
            tools=tools,
        )
        tool_calls = _tool_names(conn, before_events)
        tokens = _usage_tokens(conn, before_usage)
        session = query_one(conn, "SELECT * FROM game_sessions ORDER BY id DESC LIMIT 1")
        won = bool(session and session["status"] == "won")
        checks = [
            _check("status", result.get("status") == "completed",
                   f"status={result.get('status')}"),
            _check("required_tools",
                   {"start_game", "game_query", "game_submit"}.issubset(set(tool_calls)),
                   f"tools={tool_calls}"),
            _check("no_kb_tools",
                   not ({"get_research_context", "search_kb", "get_cipher",
                         "run_experiment", "run_hull"} & set(tool_calls)),
                   f"tools={tool_calls}"),
            _check("won", won, f"game status={session['status'] if session else 'none'}"),
        ]
        task = _result("blind_game", "仅 oracle 的差分挑战", checks,
                       duration=time.monotonic() - started, tokens=tokens,
                       tool_calls=tool_calls,
                       summary=str(result.get("summary") or ""))
    except Exception as exc:
        task = _result("blind_game", "仅 oracle 的差分挑战",
                       [_check("exception", False, str(exc))],
                       duration=time.monotonic() - started)
    finally:
        conn.close()
    return {
        "suite": "blind",
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "ok": task["status"] == "pass",
        "score": task["score"],
        "passed": 1 if task["status"] == "pass" else 0,
        "total": 1,
        "duration_s": task["duration_s"],
        "tasks": [task],
    }


def to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# SymAgent Agent 评测：{report.get('suite')}",
        "",
        f"- 生成时间：{report.get('generated_at')}",
        f"- 结果：{report.get('passed')}/{report.get('total')} pass，score={report.get('score')}",
        f"- 用时：{report.get('duration_s')}s",
        "",
        "| 任务 | 状态 | 分数 | tokens | 工具调用 | 用时(s) |",
        "| --- | --- | ---: | ---: | --- | ---: |",
    ]
    for task in report.get("tasks", []):
        lines.append(
            f"| {task['id']} | {task['status']} | {task['score']} | {task.get('tokens')} | "
            f"{', '.join(task.get('tool_calls') or []) or '-'} | {task.get('duration_s')} |"
        )
    lines.extend(["", "## 检查明细", ""])
    for task in report.get("tasks", []):
        lines.append(f"### {task['id']}：{task['title']}")
        lines.append("")
        lines.append("| 检查 | 结果 | 说明 |")
        lines.append("| --- | --- | --- |")
        for check in task.get("checks", []):
            lines.append(f"| {check['id']} | {'✅' if check['ok'] else '❌'} | {check['message']} |")
        if task.get("summary"):
            lines.extend(["", f"> {task['summary'][:1200]}"])
        lines.append("")
    lines.append("")
    return "\n".join(lines)


def write_report(report: Dict[str, Any], out: Optional[str] = None,
                 json_out: Optional[str] = None) -> Dict[str, str]:
    paths: Dict[str, str] = {}
    if out:
        from pathlib import Path

        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(to_markdown(report), encoding="utf-8")
        paths["markdown"] = str(target)
    if json_out:
        from pathlib import Path

        target = Path(json_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        paths["json"] = str(target)
    return paths
