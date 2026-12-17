from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import checkpoints, live_memory, roles, usage
from ..config import WORKSPACE_DIR, load_config
from ..db import jdump
from ..research import pipeline
from . import sessions
from .llm import LLMClient, LLMError
from .tools import TOOL_SCHEMAS, ToolContext, execute_tool

SYSTEM_PROMPT = """你是 SymAgent 的科研规划与执行智能体，服务对象是“对称密码分析与设计”方向的毕业设计平台。

你的工作方式类似 Codex / OpenCode：
1. 先调用 get_research_context 获取目标算法/方法的“知识包”，确认结构、已验证基准、平台能力、缺口和历史教训；必要时用 get_method_card 读取方法卡的适用条件/复杂度/陷阱，并用 get_knowledge_graph 追溯出处。
2. 把研究任务拆成可验证的小步骤：选择攻击类型 -> 选择建模方法 -> 运行求解器 -> 独立复核 -> 写入实验库 -> 与基准比较。
3. 任何“新结果”都必须经过独立复核，并明确区分：差分特征/区分器轮数 vs hull 下界 vs 完整密钥恢复攻击。
4. 不得编造论文、复杂度或实验数据。知识库没有的记录要标注“待补录/待核验”。
5. 优先使用 run_experiment 这样的可复现工具；只有在需要新模型时才写 Python 原型。下结论前调用 check_claim_contract，确认证据覆盖与声明边界。
6. 先读 get_research_memory，避免重复历史上超时/失败/已覆盖的配置。
7. 结束时调用 finish，给出：做了什么、证据是什么、契约检查结果、下一步建议。

当前平台已实现：
- PRESENT：差分 SAT/CP-SAT/MILP、线性 CP-SAT、差分 trail 聚类下界；
- GIFT-64：参考实现、差分/线性 CP-SAT、差分/线性聚类估计；
- SIMON：active-AND 差分特征 CP-SAT（结构复核，不是密钥恢复）；
- SM4：8-bit DDT + 32-bit 线性层的差分特征 CP-SAT；
- SPECK：精确模加差分概率 + beam search；
- 参考实现：AES/DES/SM4/SPECK/SIMON/PRESENT/GIFT-64/TEA/XTEA/Hash/XOF；
- GPU：GIFT-64 位切片差分采样；
- 文献：ePrint/OpenAlex/Crossref/arXiv/GitHub 官方源更新；
- 自主循环：symagent loop --hybrid。

可用工具（按需组合）：
- get_research_context：预算受限的知识包（算法/基准/缺口/实验/记忆/文献/标准/契约）；
- get_knowledge_graph：知识图谱邻域与出处链；
- get_research_memory：历史结果/教训/决策；
- search_kb / get_cipher / get_method_card / list_method_cards / get_capabilities / list_experiments / get_experiment；
- frontier_scan：查 2025+ 最新方向；
- list_hypotheses / propose_hypothesis / propose_task；
- run_hull：PRESENT/GIFT/SIMON/SM4 聚类下界；
- sample_diff / get_gpu：GPU 采样；
- run_python / write_file / read_file：在工作区写原型并执行；
- run_experiment：跑可复现实验并落库；
- evaluate_distinguisher：用新鲜密钥/样本统计复核差分或线性区分器，区分 confirmed / candidate / inconclusive；
- create_plan / list_plans / get_plan / run_plan：把想法变成结构化计划并执行；
- start_campaign / run_campaign：让 LLM 研究主任读 KB 生成多步 campaign，并按结果反思下一步；
- scaffold_plan：为 needs_model 计划生成 workspace 模型骨架；
- fill_plan：让 DeepSeek 自动填写 model.py，并可用 JSON 合同执行/修复；
- workspace_script 计划：LLM 写 model.py，平台执行并要求 JSON 合同 `{ok, result, verification}`；
- check_claim_contract：检查实验证据是否支撑声明；
- extract_kb_record：从论文摘要提出未核验的攻击记录候选；
- start_game / game_query / game_submit / game_submit_key：GIFT/PRESENT/SPECK 安全游戏（differential/TKR/IND-CPA）；
- list_evidence / verify_evidence：查看和校验实验/计划的可复现证据。

工作原则：
- 先用 get_research_context + get_research_memory，再决定方向；
- 优先做有 direct pilot 或可快速建模的 bounded 实验；
- 任何新结果必须独立复核；proxy 只能写成 proxy；
- `feasible` 不能写成 `optimal`；
- 不声称“首次/新颖”，除非逐条查过全文；
- 下结论前跑 check_claim_contract，契约 fail 时只能写“未通过/需补证据”；
- 结束时调用 finish。
"""


AUTONOMOUS_GOAL = """自主推进一轮研究，不要只做总结：
1. 调用 frontier_scan 看最新方向；
2. 调用 list_hypotheses 看 needs_model / proxy_only；
3. 选一个最可能在今天产出可复核结果的方向；
4. 如果有 direct pilot，用 run_experiment / run_hull / sample_diff 跑 bounded 实验；
5. 如果没有，优先用 start_campaign 让 LLM 研究主任基于 KB 生成多步计划；需要时 scaffold_plan + fill_plan；
6. 用 run_campaign 执行一步，读取 novelty/reflection 后再决定下一步；把结论用 propose_hypothesis 或 propose_task 记录下来；
7. 调用 finish，说明：做了什么、证据是什么、哪些只是 proxy/建模、下一步是什么。
禁止声称“首次/新颖”；feasible 不能写成 optimal。"""


def _log(conn: sqlite3.Connection, role: str, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
    conn.execute(
        "INSERT INTO events (experiment_id, role, message, payload_json) VALUES (NULL,?,?,?)",
        (role, message, jdump(payload) if payload is not None else None),
    )
    conn.commit()


def run_agent(conn: sqlite3.Connection, goal: str, max_tool_rounds: int = 12,
              max_tokens: int = 0, max_seconds: float = 0.0,
              system_prompt: Optional[str] = None,
              initial_message: Optional[str] = None,
              tools: Optional[List[Dict[str, Any]]] = None,
              session_id: Optional[int] = None,
              role: str = "researcher", isolation_mode: Optional[str] = None,
              worker_name: Optional[str] = None,
              workspace: Optional[str] = None,
              inject_live_memory: bool = True) -> Dict[str, Any]:
    cfg = load_config()
    llm_cfg = cfg["llm"]
    client = LLMClient(
        base_url=llm_cfg.get("base_url", ""),
        api_key=llm_cfg.get("api_key", ""),
        model=llm_cfg.get("model", ""),
        timeout=int(llm_cfg.get("timeout", 120)),
        max_retries=int(llm_cfg.get("max_retries", 3)),
        backoff_base=float(llm_cfg.get("backoff_base", 1.0)),
    )
    existing: Optional[Dict[str, Any]] = None
    if session_id is not None:
        existing = sessions.get(conn, session_id)
        if not existing:
            raise ValueError(f"agent session not found: {session_id}")
        role = role if role != "researcher" else str(existing.get("role") or "researcher")
        isolation_mode = isolation_mode or str(existing.get("isolation_mode") or "standard")
        worker_name = worker_name or existing.get("worker_name")
        workspace = workspace or existing.get("workspace")
    policy = roles.role_policy(role, isolation_mode)
    role = policy["role"]
    iso = policy["isolation_mode"]
    ws = Path(workspace).resolve() if workspace else WORKSPACE_DIR
    ws.mkdir(parents=True, exist_ok=True)
    ctx = ToolContext(conn=conn, workspace=ws, role=role, isolation_mode=iso,
                      worker_name=worker_name, session_id=session_id)
    tool_schemas = TOOL_SCHEMAS if tools is None else tools
    tool_schemas = roles.filter_tool_schemas(tool_schemas, role, iso)
    effective_system = system_prompt or SYSTEM_PROMPT
    prev_memory_hashes = None
    if existing is not None:
        raw_hashes = existing.get("memory_hashes")
        if raw_hashes:
            try:
                import json as _json
                prev_memory_hashes = _json.loads(raw_hashes)
            except Exception:
                prev_memory_hashes = None
    if inject_live_memory:
        live_memory.init_memory(ws)
        memory_pack = live_memory.memory_injection(
            ws, isolation_mode=iso, prev_hashes=prev_memory_hashes,
        )
        if memory_pack.get("content"):
            effective_system += "\n\n" + memory_pack["content"]
    try:
        from .. import skills as skills_lib
        available_skills = skills_lib.list_skills(role=role)
        if available_skills:
            lines = ["", "## Procedural skills available via `load_skill`"]
            for item in available_skills:
                lines.append(f"- `{item['name']}`: {item['description']}")
            effective_system += "\n".join(lines) + "\n"
    except Exception:
        pass
    effective_system += roles.prompt_suffix(role, iso, worker_name)

    if existing is not None:
        messages: List[Dict[str, Any]] = existing.get("messages") or [
            {"role": "system", "content": effective_system},
        ]
        messages.append({"role": "user", "content": goal})
        base_tokens = int(existing.get("tokens") or 0)
        base_tools = int(existing.get("tool_calls") or 0)
        sessions.save(conn, int(session_id), messages, base_tokens, base_tools, "running")
    else:
        messages = [
            {"role": "system", "content": effective_system},
            {"role": "user", "content": initial_message or goal},
        ]
        session_id = sessions.create(
            conn, goal, provider=llm_cfg.get("provider"), model=llm_cfg.get("model"),
            role=role, isolation_mode=iso, worker_name=worker_name, workspace=str(ws),
        )
        ctx.session_id = int(session_id)
        base_tokens = 0
        base_tools = 0
        sessions.save(conn, session_id, messages, 0, 0, "running")
    if inject_live_memory:
        try:
            import json as _json
            conn.execute(
                "UPDATE agent_sessions SET memory_hashes=? WHERE id=?",
                (_json.dumps(memory_pack.get("hashes") or {}, ensure_ascii=False), int(session_id)),
            )
            conn.commit()
        except Exception:
            pass

    def persist(status: str = "running", summary: Optional[str] = None,
                finish: bool = False) -> None:
        sessions.save(
            conn, int(session_id), messages, base_tokens + tokens_used,
            base_tools + tool_calls_used, status, summary, finish,
        )
        if status in ("completed", "budget_exceeded", "llm_error", "max_rounds"):
            try:
                checkpoints.save_checkpoint(conn, int(session_id), kind="auto", status=status)
            except Exception:
                pass

    _log(conn, "agent", f"收到研究目标：{goal}")
    started = time.monotonic()
    tokens_used = 0
    tool_calls_used = 0

    for step in range(max_tool_rounds):
        if max_seconds > 0 and time.monotonic() - started >= max_seconds:
            summary = f"预算停止：达到 {max_seconds}s 时间上限"
            _log(conn, "agent", summary)
            persist("budget_exceeded", summary, True)
            return {"status": "budget_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id}
        if max_tokens > 0 and tokens_used >= max_tokens:
            summary = f"预算停止：达到 {max_tokens} token 上限"
            _log(conn, "agent", summary)
            persist("budget_exceeded", summary, True)
            return {"status": "budget_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id}
        messages, _ = sessions.compact_messages(messages, max_chars=200_000, keep_last=12)
        try:
            data = client.chat(messages, tools=tool_schemas,
                               temperature=float(llm_cfg.get("temperature", 0.1)))
        except LLMError as exc:
            _log(conn, "agent", f"LLM 调用失败：{exc}")
            persist("llm_error", str(exc), True)
            return {"status": "llm_error", "summary": str(exc), "messages": messages,
                    "session_id": session_id}
        usage.record_usage(conn, llm_cfg.get("provider"), llm_cfg.get("model"), "agent", data)
        tokens_used += int((data.get("usage") or {}).get("total_tokens") or 0)
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        messages.append(msg)
        content = msg.get("content") or ""
        if content:
            _log(conn, "agent", content[:2000])
        calls = msg.get("tool_calls") or []
        if not calls:
            persist("completed", content, True)
            return {"status": "completed", "summary": content, "messages": messages,
                    "session_id": session_id}

        for tc in calls:
            fn = tc.get("function") or {}
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
            except json.JSONDecodeError:
                args = {}
            _log(conn, "tool_call", f"{name}({raw_args})")
            try:
                result = execute_tool(name, args, ctx)
            except Exception as exc:
                result = {"ok": False, "result": {"error": f"{type(exc).__name__}: {exc}"}}
            tool_calls_used += 1
            payload = json.dumps(result, ensure_ascii=False)
            _log(conn, "tool_result", f"{name} -> {payload[:1500]}")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", f"call_{step}"),
                    "content": payload[:20000],
                }
            )
            persist("running")
            if name == "finish":
                summary = (result.get("result") or {}).get("summary", "")
                persist("completed", summary, True)
                return {
                    "status": "completed",
                    "summary": summary,
                    "messages": messages,
                    "session_id": session_id,
                }
    # Ask for a final summary without allowing more tool calls.
    try:
        data = client.chat(
            messages + [{"role": "user", "content": "请现在只输出最终总结：做了什么、证据、边界、下一步。不要再调用工具。"}],
            tools=None,
            temperature=0.1,
        )
        usage.record_usage(conn, llm_cfg.get("provider"), llm_cfg.get("model"), "agent_summary", data)
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    except LLMError:
        content = ""
    summary = content or "达到最大工具调用轮数"
    _log(conn, "agent", summary[:2000])
    persist("max_rounds", summary, True)
    return {"status": "max_rounds", "summary": summary, "messages": messages,
            "session_id": session_id}


def run_offline(conn: sqlite3.Connection, cipher: str = "present", max_rounds: int = 4,
                objective: str = "weight", timeout: float = 30.0) -> Dict[str, Any]:
    """Deterministic research loop used when no LLM endpoint is configured."""
    _log(conn, "planner", f"离线模式：{cipher} / differential / 1..{max_rounds} 轮")
    exp = pipeline.run_experiment(
        conn, cipher, "differential", max_rounds=max_rounds, objective=objective, timeout=timeout
    )
    best = exp.get("best_result") or {}
    summary = (
        f"离线研究完成：{cipher} 差分特征，1..{max_rounds} 轮；"
        f"最佳轮数={best.get('rounds')}，活跃S盒={best.get('active_sboxes')}，"
        f"概率=2^({best.get('probability_log2')})，报告={exp.get('report_path')}"
    )
    _log(conn, "planner", summary)
    return {"status": "completed", "summary": summary, "experiment": exp}
