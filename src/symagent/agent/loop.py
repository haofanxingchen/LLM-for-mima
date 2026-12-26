from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Dict, List, Optional

from .. import living_memory, roles, usage
from .. import skills as skills_lib
from ..config import load_config
from ..db import jdump
from ..research import pipeline
from . import sessions
from .llm import LLMClient, LLMError
from .tools import TOOL_SCHEMAS, ToolContext, execute_tool

# Read-only tools are prone to A->B->A->B oscillation when a model is stuck.
READ_ONLY_TOOLS = {
    "search_kb", "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
    "get_research_context", "get_knowledge_graph", "get_research_memory", "list_experiments",
    "get_experiment", "list_plans", "get_plan", "list_evidence", "list_hypotheses",
    "read_file", "living_memory_read", "library_search", "library_read", "library_cards",
    "list_compute_jobs", "get_compute_job", "frontier_scan", "get_gpu", "analyze_sbox",
    "estimate_attack_cost", "search_skills", "list_paper_reproductions", "semantic_kb_search",
}

SYSTEM_PROMPT = """你是 SymAgent 的自主科研规划与执行智能体，服务对象是对称密码分析与设计研究用户。

核心交互原则（用户友好 + 高度自主）：
- 用户只需用自然语言提出目标（例如“帮我分析 SPECK32 并导出 SAT/SMT 模型”“对比 PRESENT 和 GIFT 的 S 盒”“分析 Deoxys-BC-256 相关调柄密钥”），你应当**主动拆解计划、直接调用工具完成实验与独立复核、输出清晰直观的中文结论与下一步建议**，不要把繁琐的参数或步骤拆解推回给用户。
- 优先使用 `semantic_kb_search`（跨语种混合语义+FTS5 检索）与 `get_research_context` 快速定位目标算法、标准、文献、方法卡与历史教训。
- 任何新结果或分析结论必须经过独立复核，并严格区分：缩减轮特征/区分器 vs hull 下界 vs 完整密钥恢复；绝不编造论文、复杂度或实验数据。
- 下结论前视需要调用 `check_claim_contract`；结束时调用 `finish`，输出结构化中文报告（核心结论、实测数据、边界说明、推荐下一步）。

当前平台已实现（全量最新能力）：
- **55/55 算法档案与参考实现**、**149/149 官方/参考测试向量全部通过**，覆盖 7 个全套 SPN（PRESENT/GIFT/RECTANGLE/SKINNY/LED/MIDORI/PRINCE）、AES、ARIA、Deoxys-BC、QARMA-64、Serpent、LowMC、ARX（SPECK/SIMON/LEA/CHAM/SPARX/Alzette/BLAKE2s/BLAKE3/SipHash/Chaskey/ChaCha20/Salsa20）、AEAD（Ascon/Grain-128AEAD/ChaCha20-Poly1305）、流密码（Trivium/Grain/ZUC）、Hash/海绵（MD5/SHA-1/SHA-256/SHA-512/SHA-3/SM3/PHOTON/Gimli/Xoodoo）、算术化友好置换（Poseidon2）与一次性多项式 MAC（Poly1305）；
- **40 张可执行方法卡（0 reference-only）**、**433 篇零重复核验文献**、**58 项标准规范**、**200 条攻击基准**、**60 个开源工具模板**、**219 份技能包**与 **80 篇可一键运行并独立复核的论文复现**；
- **76 个 Agent 工具与 21 个高级原语**（`run_advanced_primitive`）：包含 CLAASP 级统一 `CipherDAG`（差分/精确线性 Wallen 自动机/Autoguess/雪崩 SAC+BIC）、多格式形式化模型导出（DIMACS CNF+PySAT / SMT-LIB2+Z3 / CPLEX LP / MiniZinc）、sboxU 级 S 盒 CCZ 不变量与 4-bit 仿射等价求解、AlphaEvolve 进化区分器发现、AutoDiVer 多密钥可达性验证、5 项盲测发现基准（`blind_benchmark`）、不可能回旋镖、Super-Sbox 回弹、LFSR 快速相关置信传播、Splice-and-Cut MITM 原像、仿射不变子空间检测、海绵碰撞/零和与量子资源估算。

常用高价值工具速查：
- `semantic_kb_search` / `get_research_context` / `search_skills` / `load_skill`：跨语种语义检索、上下文包与 219 份技能指南；
- `analyze_cipher_dag` / `run_advanced_primitive(export_formal_models)`：统一 CipherDAG 差分+线性+统计分析与 4 格式求解器模型导出；
- `run_advanced_primitive(sbox_invariants_and_equiv)` / `analyze_sbox`：sboxU 级 S 盒审计与 4-bit 仿射等价证明；
- `run_advanced_primitive(evolve_distinguisher)` / `evaluate_distinguisher`：进化差分-线性发现与新鲜密钥独立验证；
- `run_advanced_primitive(trail_realizability)` / `run_advanced_primitive(blind_benchmark)`：多密钥可达性检验与 5 项盲测基准；
- `run_advanced_primitive(frontier_cipher_analysis)`：BLAKE3 / SipHash / Deoxys-BC / Poseidon2 / Poly1305 / QARMA-64 / Serpent / LowMC 专属分析；
- `list_paper_reproductions` / `reproduce_paper`：一键运行 80 篇已注册论文复现实验；
- `run_experiment` / `run_hull` / `search_boomerang` / `search_differential_linear` / `search_division_property` / `check_impossible_differential` / `plan_key_recovery` / `solve_guess_and_determine` / `start_campaign` / `check_claim_contract` / `finish`。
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


def jaccard_similarity(text_a: str, text_b: str) -> float:
    """Word/character-bigram Jaccard similarity for CipherLab-style duplicate-post/prose guard."""
    import re

    def _toks(s: str) -> set:
        low = (s or "").lower().strip()
        words = set(re.findall(r"[a-z0-9_]+", low))
        cjk = "".join(re.findall(r"[\u4e00-\u9fff]", low))
        for i in range(max(0, len(cjk) - 1)):
            words.add(cjk[i:i + 2])
        return words

    ta, tb = _toks(text_a), _toks(text_b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def run_agent(conn: sqlite3.Connection, goal: str, max_tool_rounds: int = 12,
              max_tokens: int = 0, max_seconds: float = 0.0,
              system_prompt: Optional[str] = None,
              initial_message: Optional[str] = None,
              tools: Optional[List[Dict[str, Any]]] = None,
              session_id: Optional[int] = None,
              role: Optional[str] = None,
              isolation: Optional[str] = None,
              skills: Optional[List[str]] = None,
              team_run_id: Optional[int] = None,
              deadline: Optional[float] = None,
              max_concurrent_jobs: int = 2,
              living_memory_enabled: bool = True) -> Dict[str, Any]:
    cfg = load_config()
    llm_cfg = cfg["llm"]
    client = LLMClient(
        base_url=llm_cfg.get("base_url", ""),
        api_key=llm_cfg.get("api_key", ""),
        model=llm_cfg.get("model", ""),
        timeout=int(llm_cfg.get("timeout", 120) or 120),
    )
    role_cfg = roles.get_role(role) if role else None
    isolation = (isolation or (role_cfg["isolation"] if role_cfg else "standard")).lower()
    allowed = roles.allowed_tools(role) if role else None

    memory_block = ""
    if living_memory_enabled and isolation in living_memory.VISIBILITY:
        memory_block = living_memory.injection_text(isolation=isolation)
    if system_prompt is not None:
        sys_prompt = system_prompt
    elif role:
        sys_prompt = roles.system_prompt(role, extra_skills=skills, memory_block=memory_block)
    else:
        parts = [SYSTEM_PROMPT]
        skill_block = skills_lib.prompt_block(None, extra=skills)
        if skill_block:
            parts.append(skill_block)
        if memory_block:
            parts.append("## 共享活记忆（有界，按隔离模式过滤）\n" + memory_block)
        sys_prompt = "\n\n".join(parts)

    base_schemas = TOOL_SCHEMAS if tools is None else tools
    if allowed is not None:
        tool_schemas = [
            item for item in base_schemas
            if item.get("function", {}).get("name") in allowed
            or item.get("function", {}).get("name") in ("finish", "load_skill")
        ]
    else:
        tool_schemas = base_schemas

    started = time.monotonic()
    budget_deadline = (started + float(max_seconds)) if max_seconds and max_seconds > 0 else None
    hard_deadline = min(x for x in (budget_deadline, deadline) if x is not None) if (
        budget_deadline is not None or deadline is not None
    ) else None
    ctx = ToolContext(
        conn=conn, role=role, isolation=isolation, deadline=hard_deadline,
        session_id=session_id, max_concurrent_jobs=max_concurrent_jobs,
    )

    if session_id is not None:
        existing = sessions.get(conn, session_id)
        if not existing:
            raise ValueError(f"agent session not found: {session_id}")
        messages: List[Dict[str, Any]] = existing.get("messages") or [
            {"role": "system", "content": sys_prompt},
        ]
        messages.append({"role": "user", "content": goal})
        base_tokens = int(existing.get("tokens") or 0)
        base_tools = int(existing.get("tool_calls") or 0)
        sessions.save(conn, int(session_id), messages, base_tokens, base_tools, "running")
    else:
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": initial_message or goal},
        ]
        session_id = sessions.create(
            conn, goal, provider=llm_cfg.get("provider"), model=llm_cfg.get("model"),
            role=role, team_run_id=team_run_id, isolation=isolation,
        )
        base_tokens = 0
        base_tools = 0
        sessions.save(conn, session_id, messages, 0, 0, "running")
    ctx.session_id = int(session_id)

    def persist(status: str = "running", summary: Optional[str] = None,
                finish: bool = False) -> None:
        sessions.save(
            conn, int(session_id), messages, base_tokens + tokens_used,
            base_tools + tool_calls_used, status, summary, finish,
        )

    _log(conn, "agent", f"收到研究目标：{goal}"
         + (f"（角色={role}，隔离={isolation}）" if role else ""))
    tokens_used = 0
    tool_calls_used = 0
    recent_sigs: List[str] = []
    recent_thoughts: List[str] = []

    for step in range(max_tool_rounds):
        now = time.monotonic()
        if budget_deadline is not None and now >= budget_deadline:
            summary = f"预算停止：达到 {max_seconds}s 时间上限"
            _log(conn, "agent", summary)
            persist("budget_exceeded", summary, True)
            return {"status": "budget_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id}
        if deadline is not None and now >= deadline:
            summary = "墙钟截止：团队/会话 wall-clock deadline 已到"
            _log(conn, "agent", summary)
            persist("deadline_exceeded", summary, True)
            return {"status": "deadline_exceeded", "summary": summary,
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
            if recent_thoughts and jaccard_similarity(content, recent_thoughts[-1]) >= 0.78:
                _log(conn, "agent_loop_guard", "检测到连续高相似文本输出（Jaccard>=0.78），已提醒模型避免空转。")
            recent_thoughts.append(content[:1000])
            recent_thoughts = recent_thoughts[-4:]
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
            sig = name + "|" + json.dumps(args, ensure_ascii=False, sort_keys=True)[:500]
            guard_reason = None
            if name != "finish":
                if len(recent_sigs) >= 2 and recent_sigs[-1] == sig and recent_sigs[-2] == sig:
                    guard_reason = f"连续第 3 次相同调用 {name} 已拦截（loop_guard）；请改用已有结果、换参数或 finish 总结。"
                elif (len(recent_sigs) >= 4 and recent_sigs[-1] == recent_sigs[-3]
                      and recent_sigs[-2] == recent_sigs[-4] and name in READ_ONLY_TOOLS
                      and recent_sigs[-1].split("|", 1)[0] in READ_ONLY_TOOLS):
                    guard_reason = f"只读工具 2-周期振荡已拦截（{name} ↔ {recent_sigs[-2].split('|', 1)[0]}，loop_guard）；请基于已读信息行动或 finish。"
            if guard_reason:
                result = {"ok": False, "result": guard_reason}
                _log(conn, "agent_loop_guard", guard_reason, {"tool": name, "args": args})
            else:
                try:
                    result = execute_tool(name, args, ctx)
                except Exception as exc:  # tool errors must not kill the session
                    result = {"ok": False, "result": f"tool {name} raised {type(exc).__name__}: {exc}"}
                recent_sigs.append(sig)
                recent_sigs = recent_sigs[-8:]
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
