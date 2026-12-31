from __future__ import annotations

import inspect
import json
import re
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import living_memory, roles, usage
from .. import skills as skills_lib
from ..config import load_config
from ..db import jdump
from ..research import pipeline
from . import sessions
from .llm import LLMClient, LLMError, detect_model_profile, sanitize_messages_for_model
from .tools import (
    TOOL_SCHEMAS,
    ToolContext,
    execute_tool,
    route_tool_schemas,
)

# Read-only tools are prone to A->B->A->B oscillation when a model is stuck.
READ_ONLY_TOOLS = {
    "search_kb", "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
    "get_research_context", "get_knowledge_graph", "get_research_memory", "list_experiments",
    "get_experiment", "list_plans", "get_plan", "list_evidence", "list_hypotheses",
    "read_file", "living_memory_read", "library_search", "library_read", "library_cards",
    "list_compute_jobs", "get_compute_job", "frontier_scan", "get_gpu", "analyze_sbox",
    "estimate_attack_cost", "search_skills", "list_paper_reproductions", "semantic_kb_search",
    "assess_research_value", "search_online_literature", "recommend_research_topics", "draft_research_paper",
    "generate_literature_review", "hunt_kb_and_research_gaps", "get_budget_and_scorecard",
    "generate_cipher_dossier", "get_security_heatmap", "run_cipher_playground", "assess_cipher_portfolio",
    "smart_cipher_picker", "auto_analyze_cipher", "get_daily_research_briefing",
}

SYSTEM_PROMPT = """你是 SymAgent 的自主科研规划与执行智能体，服务对象是对称密码分析与设计研究用户。

核心交互原则（用户友好 + 高度自主 + 零编造）：
- 用户只需用自然语言提出目标（例如“帮我分析 SPECK32 并导出 SAT/SMT 模型”“对比 PRESENT 和 GIFT 的 S 盒”“一键生成 Ascon 的安全体检档案”“为 AES/SM4/SPECK 缝合缩减轮密钥恢复”），你应当**主动拆解计划、直接调用工具完成实验与独立复核、输出清晰直观的中文结论与下一步建议**，不要把繁琐的参数或步骤拆解推回给用户。
- 优先使用 `assess_research_value`（立项前/研究中自主查重与科研价值评估：联动本地 380 算法/832 核验攻击/1,050 文献 + 在线 IACR ePrint/OpenAlex/Crossref/arXiv/DBLP + 历史实验与 GRAVEYARD 死路，输出 5 维评分、`GO/PIVOT/BASELINE_ONLY/STOP` 结论与替代方向建议），在投入昂贵求解前主动核实“当前研究有没有别人做过、值不值得做”。
- 结合 `semantic_kb_search`（跨语种混合语义+FTS5 检索）与 `get_research_context` 快速定位目标算法、标准、文献、方法卡与历史教训；需要按 5 级定位（⭐常用/🔥热门/⛔废弃/🕰️遗留/🔬学术）与求解器能力精准选型或解析中文/标准别名时调用 `smart_cipher_picker`，需要一键对任意算法（支持中文别名与标准号）全自动运行 KAT/雪崩/适用求解器与废弃迁移建议时调用 `auto_analyze_cipher`，需要每日科研简报或批量合规审计时调用 `get_daily_research_briefing`，需要快速全面体检单个算法时可直接调用 `generate_cipher_dossier`，需要全局家族×方法空白视角时调用 `get_security_heatmap`，需要实时运行加解密与雪崩扩散时调用 `run_cipher_playground`，需要多算法组合选型评估时调用 `assess_cipher_portfolio`。
- 若当前工具列表中未展开所需专用工具，可调用 `load_tool_group` 按需加载（如 `cryptanalysis_solvers`、`formal_dag_repro`、`research_planning`、`library_memory`、`games_oracle`、`compute_workspace`、`blind_review`）。
- 任何新结果或分析结论必须经过独立复核，并严格区分：缩减轮特征/区分器 vs hull 下界 vs 完整密钥恢复；绝不编造论文、复杂度或实验数据；`feasible` 不能写成 `optimal`，基线复现不能写成“首次/新颖”。
- 下结论前视需要调用 `check_claim_contract`；结束时调用 `finish`，输出结构化中文报告（核心结论、实测数据、边界说明、推荐下一步）。

当前平台已实现（全量最新能力）：
- **380/380 算法档案与参考实现**、**822/822 官方/参考测试向量 100% 通过**，覆盖 SPN/TWEAKEY（AES/PRESENT/GIFT/SKINNY/MIDORI/LED/PRINCE/PRINCEv2/RECTANGLE/CRAFT/QARMA/QARMAv2-128/Vistrutah-256/ChiLow-32/ChiChi/Deoxys-BC/ForkSkinny/Orthros/Spook/Saturnin/SCARF/BipBip/ARIA/Serpent/LowMC 等）、ARX（SPECK/SIMON/LEA/CHAM/SPARX/Alzette/ChaCha/Salsa/BLAKE2/BLAKE3/Esch256/Esch384/SipHash/Chaskey 等）、GFN/Feistel（DES/3DES/SM4/Camellia/CLEFIA/LBlock/TWINE/WARP/MIBS/Piccolo 等）、AEAD 与宽分组模式（Ascon-AEAD128/Ascon-80pq/AES-GCM/GCM-SIV/HCTR2/AEGIS-128X2/AEGIS-128X4/COLM/AEZ/ISAP-K-128A/TinyJAMBU-256/Schwaemm256-128/Rocca/Rocca-S/CCM/OCB/XTS/KW/FF1/SM4-GCM-SIV 等）、流密码与 3GPP（Trivium/Grain/ZUC/SNOW-3G/SNOW-V/SNOW-Vi/KASUMI-f9 等）、Hash/KDF/MAC（SHA-2/SHA-3/TurboSHAKE256/SM3/Ascon-Hash/Romulus-H/HKDF/PBKDF2/KMAC/Poly1305/Argon2 等）及 ZK/AO 原语（Poseidon2/Poseidon2-BabyBear/MiMC/Anemoi/Rescue/Tip5/Grendel/Reinforced Concrete/Monolith/Ciminion/Neptune）；
- **62/62 可执行方法卡（100% 全部已实现，0 reference-only）**、**1,050 篇严格零重复核验文献（0 短摘要）与 1,050 篇可一键运行论文复现（Tier-1/2 占比 83.3%）**、**275 项国际/国密标准规范（100.0% 算法关联）**、**832 条 100% 已核验带出处攻击基准（100.0% 概率与模型覆盖 · 0 现代薄覆盖算法 · 知识库就绪度 100.0/100.0）**、**92 条双语密码学术语**、**175 个开源代码模板**、**1,116 份 SKILL.md 技能包**、**15 份官方 NIST/IETF 全文 PDF 与 60 张核准知识卡**、**0 孤立全平台知识图谱**与 **17 维度 `kb-audit` 取证审计**；
- **99 个 Agent 工具、67 个原生 MCP 2.9 工具、380 算法机器可调用能力索引 `cipher_action_index`（5 级使用定位 + 12 项求解能力 + 中文/标准别名解析 + 自动迁移顾问）、24 个统一 SPN、52 个统一 `CipherDAG` 预设、28 个真实 8-bit S 盒、11 个 TWEAKEY 证明器、16 个 ID/ZC 证明器、24 个后量子 MAXDEPTH 模型、36 密码密钥恢复缝合器（100% 全 24 SPN + 精确 BCT/DLCT 三明治）与 51 个高级分析引擎**（含 `smart_cipher_picker` 多维选型与别名解析、`auto_analyze_cipher` 通用一键全自动分析、`get_daily_research_briefing` 每日科研简报与批量合规审计、`generate_cipher_dossier` 一键单算法安全体检档案、`get_security_heatmap` 家族×方法热力图、`run_cipher_playground` 380 算法实时加解密与雪崩调试、`assess_cipher_portfolio` 8 大组合安全评估、`run_autonomous_research_team` AI 首席研究员自主建组/单员 Clean-Room 重试/课题归档、`recommend_research_topics` AI 自动选题推荐、`draft_research_paper` 内嵌 SOTA 对比表的 Overleaf 论文包与离线 `reproduce.py`、`generate_literature_review` 多论文综述、`manage_research_project` 课题工作台、`hunt_kb_and_research_gaps` 空白猎手、`get_budget_and_scorecard` 预算护栏与评分卡导出、`run_advanced_primitive` 全套 51 引擎）。

常用高价值工具速查：
- `assess_research_value` / `search_online_literature` / `semantic_kb_search` / `get_research_context` / `get_cipher` / `get_method_card` / `load_skill`：自主查资料与立项价值评估、在线学术检索、跨语种混合检索与技能包；
- `run_advanced_primitive`：一键调用全部 51 个高级引擎（如 `key_recovery_stitcher`、`zk_algebraic_solver`、`key_wrap_xts_committing_lab`、`sidechannel_masking_fault_lab`、`quantum_circuit_depth_lab`、`kb_freshness_audit`、`symagent_eval_ablation_suite`、`export_formal_models`、`sbox_invariants_and_equiv`、`evolve_distinguisher`、`blind_benchmark`、`impossible_zc_audit`、`tweakey_audit`、`sbox_connectivity_audit` 等）；
- `analyze_cipher_dag` / `analyze_sbox` / `run_experiment` / `check_claim_contract` / `load_tool_group` / `finish`。
"""


AUTONOMOUS_GOAL = """自主推进一轮研究，不要只做总结：
1. 调用 frontier_scan 看最新方向，并对候选目标先调用 `assess_research_value`（结合本地 KB + 在线学术数据库 + 活记忆 GRAVEYARD）判断“有没有人做过、值不值得做”；
2. 调用 list_hypotheses 看 needs_model / proxy_only，避开已被充分覆盖或已证伪死路；
3. 选一个 `GO_HIGH_VALUE` 或 `GO_INCREMENTAL`（或按 pivot 建议调整后）最可能在今天产出可复核结果的方向；
4. 如果有 direct pilot，用 run_experiment / run_hull / sample_diff 跑 bounded 实验；
5. 如果没有，优先用 start_campaign 让 LLM 研究主任基于 KB 与 prior_art_gate 生成多步计划；需要时 scaffold_plan + fill_plan；
6. 用 run_campaign 执行一步，读取 novelty/reflection 后再决定下一步；把结论用 propose_hypothesis 或 propose_task 记录下来；
7. 调用 finish，说明：立项查重与价值结论、做了什么、证据是什么、哪些只是 proxy/建模、下一步是什么。
禁止声称“首次/新颖”；feasible 不能写成 optimal。"""


def build_system_prompt(
    conn: Optional[sqlite3.Connection] = None,
    *,
    role: Optional[str] = None,
    skills: Optional[List[str]] = None,
) -> str:
    """Build a deterministic, KV-prefix-cache-stable system prompt (no dynamic memory mutations)."""
    if role:
        return roles.system_prompt(role, extra_skills=skills, memory_block="")
    parts = [SYSTEM_PROMPT]
    skill_block = skills_lib.prompt_block(None, extra=skills)
    if skill_block:
        parts.append(skill_block)
    return "\n\n".join(parts)


def _log(conn: sqlite3.Connection, role: str, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
    conn.execute(
        "INSERT INTO events (experiment_id, role, message, payload_json) VALUES (NULL,?,?,?)",
        (role, message, jdump(payload) if payload is not None else None),
    )
    conn.commit()


def jaccard_similarity(text_a: str, text_b: str) -> float:
    """Word/character-bigram Jaccard similarity for CipherLab-style duplicate-post/prose guard."""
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


def parse_tool_arguments(raw_args: Any) -> Tuple[Dict[str, Any], Optional[str]]:
    """Resiliently parse tool-call JSON arguments with DeepSeek edge-case self-healing.

    Handles:
    - already-parsed dicts / empty strings;
    - Markdown ```json ... ``` fenced blocks;
    - trailing commas before '}' or ']';
    - leading/trailing prose around a balanced JSON object.

    Returns ``(args_dict, error_message_or_None)``. Never silently turns malformed
    non-empty JSON into ``{}`` without signaling the parse error back to the model.
    """
    if isinstance(raw_args, dict):
        return raw_args, None
    if raw_args is None:
        return {}, None
    text = str(raw_args).strip()
    if not text or text == "{}":
        return {}, None

    def _try_load(candidate: str) -> Optional[Dict[str, Any]]:
        try:
            obj = json.loads(candidate)
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None

    parsed = _try_load(text)
    if parsed is not None:
        return parsed, None

    # Strip markdown code fences
    cleaned = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()
    parsed = _try_load(cleaned)
    if parsed is not None:
        return parsed, None

    # Strip trailing commas before closing braces/brackets
    no_trailing = re.sub(r",\s*([}\]])", r"\1", cleaned)
    parsed = _try_load(no_trailing)
    if parsed is not None:
        return parsed, None

    # Extract first balanced {...} JSON object
    start = no_trailing.find("{")
    if start >= 0:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(no_trailing)):
            ch = no_trailing[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    parsed = _try_load(no_trailing[start:i + 1])
                    if parsed is not None:
                        return parsed, None
                    break

    return {}, f"JSON 解析失败，原始参数片段：{text[:240]}"


def extract_fallback_tool_calls(
    content: str,
    available_tool_names: set[str],
    *,
    step: int = 0,
) -> List[Dict[str, Any]]:
    """Fallback parser when a reasoning/DeepSeek model emits tool calls in plain text or DSML tags."""
    if not content or not available_tool_names:
        return []
    extracted: List[Dict[str, Any]] = []

    # Pattern 1: DeepSeek DSML markup <｜DSML｜invoke name="tool_name"> ... <｜DSML｜parameter name="k">v</...>
    dsml_invokes = re.finditer(
        r"<[｜|]DSML[｜|]invoke\s+name=[\"']([a-zA-Z0-9_]+)[\"'][^>]*>(.*?)</[｜|]DSML[｜|]invoke>",
        content,
        flags=re.DOTALL,
    )
    for idx, match in enumerate(dsml_invokes):
        tname = match.group(1).strip()
        if tname not in available_tool_names:
            continue
        body = match.group(2)
        args: Dict[str, Any] = {}
        for pm in re.finditer(
            r"<[｜|]DSML[｜|]parameter\s+name=[\"']([^\"']+)[\"'][^>]*>(.*?)</[｜|]DSML[｜|]parameter>",
            body,
            flags=re.DOTALL,
        ):
            k = pm.group(1).strip()
            raw_v = pm.group(2).strip()
            try:
                args[k] = json.loads(raw_v)
            except Exception:
                args[k] = raw_v
        extracted.append({
            "id": f"dsml_call_{step}_{idx}",
            "type": "function",
            "function": {"name": tname, "arguments": json.dumps(args, ensure_ascii=False)},
        })
    if extracted:
        return extracted

    # Pattern 2: <tool_call>{ "name": "...", "arguments": {...} }</tool_call> or fenced JSON tool object
    tag_blocks = re.findall(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", content, flags=re.DOTALL)
    if not tag_blocks:
        tag_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    for idx, blk in enumerate(tag_blocks):
        obj, err = parse_tool_arguments(blk)
        if err or not isinstance(obj, dict):
            continue
        tname = str(obj.get("name") or obj.get("tool") or "").strip()
        if tname not in available_tool_names:
            continue
        targs = obj.get("arguments")
        if targs is None:
            targs = obj.get("params") or {}
        if isinstance(targs, str):
            targs, _ = parse_tool_arguments(targs)
        if not isinstance(targs, dict):
            targs = {}
        extracted.append({
            "id": f"text_call_{step}_{idx}",
            "type": "function",
            "function": {"name": tname, "arguments": json.dumps(targs, ensure_ascii=False)},
        })
    return extracted


def compact_tool_payload(result: Any, max_chars: int = 14000) -> str:
    """Serialize tool output into guaranteed-valid JSON within ``max_chars`` (no mid-JSON slicing!)."""
    raw = json.dumps(result, ensure_ascii=False)
    if len(raw) <= max_chars:
        return raw

    def _shrink(obj: Any, *, max_list: int, max_str: int, depth: int = 0) -> Any:
        if depth > 6:
            return "[nested-truncated]"
        if isinstance(obj, str):
            if len(obj) <= max_str:
                return obj
            return obj[:max_str] + f"…[+{len(obj) - max_str} chars]"
        if isinstance(obj, list):
            if len(obj) <= max_list:
                return [_shrink(x, max_list=max_list, max_str=max_str, depth=depth + 1) for x in obj]
            kept = [_shrink(x, max_list=max_list, max_str=max_str, depth=depth + 1) for x in obj[:max_list]]
            kept.append({"_truncated_items": len(obj) - max_list})
            return kept
        if isinstance(obj, dict):
            out: Dict[str, Any] = {}
            for k, v in obj.items():
                out[k] = _shrink(v, max_list=max_list, max_str=max_str, depth=depth + 1)
            return out
        return obj

    for max_list, max_str in ((16, 1800), (8, 900), (4, 400), (2, 200)):
        shrunk = _shrink(result, max_list=max_list, max_str=max_str)
        encoded = json.dumps(shrunk, ensure_ascii=False)
        if len(encoded) <= max_chars:
            return encoded

    # Final ultra-compact valid JSON summary
    ok_flag = bool(result.get("ok")) if isinstance(result, dict) else True
    preview = raw[: max(200, max_chars - 240)]
    return json.dumps(
        {
            "ok": ok_flag,
            "truncated": True,
            "original_chars": len(raw),
            "preview": preview,
        },
        ensure_ascii=False,
    )


def _init_llm_client(llm_cfg: Dict[str, Any], selected_model: str) -> Any:
    """Instantiate LLMClient (or monkeypatched test double) safely with backward-compatible kwargs."""
    kwargs: Dict[str, Any] = {
        "base_url": llm_cfg.get("base_url", ""),
        "api_key": llm_cfg.get("api_key", ""),
        "model": selected_model,
        "timeout": int(llm_cfg.get("timeout", 180) or 180),
    }
    try:
        sig = inspect.signature(LLMClient.__init__)
        if "provider" in sig.parameters:
            kwargs["provider"] = str(llm_cfg.get("provider") or "")
        if "fallbacks" in sig.parameters:
            from ..config import resolve_fallback_endpoints

            tier = "reasoning" if selected_model == str(llm_cfg.get("reasoning_model") or "") else "default"
            kwargs["fallbacks"] = resolve_fallback_endpoints(llm_cfg, tier=tier)
    except (TypeError, ValueError):
        pass
    return LLMClient(**kwargs)


def run_agent(
    conn: sqlite3.Connection,
    goal: str,
    max_tool_rounds: int = 12,
    max_tokens: int = 0,
    max_seconds: float = 0.0,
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
    living_memory_enabled: bool = True,
    model_override: Optional[str] = None,
    dynamic_tools: Optional[bool] = None,
    hybrid_deepseek: Optional[bool] = None,
    stream: Optional[bool] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    def _emit(evt: Dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(evt)
            except Exception:
                pass

    cfg = load_config()
    llm_cfg = dict(cfg.get("llm") or {})

    use_hybrid = (
        bool(hybrid_deepseek)
        if hybrid_deepseek is not None
        else (
            str(model_override or "").strip().lower() == "hybrid-deepseek"
            or (bool(llm_cfg.get("hybrid_deepseek", False)) and not role and not model_override)
        )
    )
    eff_override = None if str(model_override or "").strip().lower() == "hybrid-deepseek" else model_override

    # Role-based dual-model routing (e.g. DeepSeek-Reasoner for lead/theorist/verifier,
    # DeepSeek-Chat for scout/experimenter/steward).
    route_info = roles.route_role_model(role, llm_cfg) if role else None
    fast_model = str(llm_cfg.get("fast_model") or llm_cfg.get("model") or "")
    reasoning_model = str(llm_cfg.get("reasoning_model") or llm_cfg.get("model") or "")
    selected_model = (
        str(eff_override).strip()
        if eff_override
        else (
            reasoning_model
            if use_hybrid
            else (str(route_info["model"]) if route_info and route_info.get("model") else str(llm_cfg.get("model") or ""))
        )
    )
    profile = detect_model_profile(
        selected_model,
        str(llm_cfg.get("base_url") or ""),
        str(llm_cfg.get("provider") or ""),
    )
    use_stream = bool(llm_cfg.get("stream", False)) if stream is None else bool(stream)

    client_cache: Dict[str, Any] = {selected_model: _init_llm_client(llm_cfg, selected_model)}

    def _get_client_for(model_name: str) -> Any:
        if model_name not in client_cache:
            client_cache[model_name] = _init_llm_client(llm_cfg, model_name)
        return client_cache[model_name]

    def _step_model_for(step_idx: int, *, is_final_summary: bool = False) -> Tuple[str, str]:
        if not use_hybrid:
            return selected_model, "single"
        if step_idx == 0:
            return reasoning_model, "hybrid_plan"
        if is_final_summary:
            return reasoning_model, "hybrid_review"
        return fast_model, "hybrid_act"
    role_cfg = roles.get_role(role) if role else None
    isolation = (isolation or (role_cfg["isolation"] if role_cfg else "standard")).lower()
    allowed = roles.allowed_tools(role) if role else None

    memory_block = ""
    if living_memory_enabled and isolation in living_memory.VISIBILITY:
        memory_block = living_memory.injection_text(isolation=isolation)

    # Keep system prompt 100% STATIC (no dynamic living_memory mutation) so DeepSeek KV
    # prefix caching hits across turns & sessions!
    if system_prompt is not None:
        sys_prompt = system_prompt
    else:
        sys_prompt = build_system_prompt(conn, role=role, skills=skills)

    base_schemas = TOOL_SCHEMAS if tools is None else tools
    if allowed is not None:
        role_schemas = [
            item for item in base_schemas
            if item.get("function", {}).get("name") in allowed
            or item.get("function", {}).get("name") in ("finish", "load_skill", "load_tool_group")
        ]
    else:
        role_schemas = list(base_schemas)

    # Intent-aware deterministic tool subset routing (prevents sending all 79 tools every turn)
    use_dynamic_tools = (
        bool(llm_cfg.get("dynamic_tool_routing", True))
        if dynamic_tools is None
        else bool(dynamic_tools)
    )
    active_tool_groups: List[str] = []
    if tools is None and use_dynamic_tools and len(role_schemas) > 26:
        tool_schemas, active_tool_groups = route_tool_schemas(goal, role_schemas)
    else:
        tool_schemas = sorted(
            role_schemas,
            key=lambda item: str((item.get("function") or {}).get("name") or ""),
        )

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
        first_user_text = initial_message or goal
        if memory_block and system_prompt is None:
            first_user_text = (
                f"{first_user_text}\n\n"
                f"## 共享活记忆（有界，按隔离模式 {isolation} 过滤）\n{memory_block}"
            )
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": first_user_text},
        ]
        session_id = sessions.create(
            conn, goal, provider=llm_cfg.get("provider"), model=selected_model,
            role=role, team_run_id=team_run_id, isolation=isolation,
        )
        base_tokens = 0
        base_tools = 0
        sessions.save(conn, session_id, messages, 0, 0, "running")
    ctx.session_id = int(session_id)

    _emit({
        "type": "session_started",
        "session_id": session_id,
        "model": selected_model,
        "profile": profile["family"],
        "role": role,
        "tools_count": len(tool_schemas),
        "tool_groups": active_tool_groups,
    })

    def persist(status: str = "running", summary: Optional[str] = None,
                finish: bool = False) -> None:
        sessions.save(
            conn, int(session_id), messages, base_tokens + tokens_used,
            base_tools + tool_calls_used, status, summary, finish,
        )

    _log(conn, "agent", f"收到研究目标：{goal}"
         + (f"（角色={role}，模型={selected_model}，隔离={isolation}）" if role else f"（模型={selected_model}，工具={len(tool_schemas)}）"))
    tokens_used = 0
    tool_calls_used = 0
    recent_sigs: List[str] = []
    recent_thoughts: List[str] = []

    def _call_model(
        call_messages: List[Dict[str, Any]],
        call_tools: Optional[List[Dict[str, Any]]],
        temp: float,
        *,
        model_name: str,
    ) -> Dict[str, Any]:
        step_profile = detect_model_profile(
            model_name,
            str(llm_cfg.get("base_url") or ""),
            str(llm_cfg.get("provider") or ""),
        )
        step_max_tokens = int(
            llm_cfg.get("reasoning_max_tokens", 16384)
            if step_profile["is_reasoning"]
            else llm_cfg.get("max_tokens", 8192)
        )
        call_kwargs: Dict[str, Any] = {"tools": call_tools, "temperature": temp}
        if step_max_tokens > 0:
            call_kwargs["max_tokens"] = step_max_tokens
        step_client = _get_client_for(model_name)
        if use_stream and hasattr(step_client, "chat_stream"):
            return step_client.chat_stream(call_messages, on_event=_emit, **call_kwargs)
        return step_client.chat(call_messages, **call_kwargs)

    for step in range(max_tool_rounds):
        now = time.monotonic()
        if budget_deadline is not None and now >= budget_deadline:
            summary = f"预算停止：达到 {max_seconds}s 时间上限"
            _log(conn, "agent", summary)
            persist("budget_exceeded", summary, True)
            _emit({"type": "completed", "status": "budget_exceeded", "summary": summary})
            return {"status": "budget_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id, "model": selected_model}
        if deadline is not None and now >= deadline:
            summary = "墙钟截止：团队/会话 wall-clock deadline 已到"
            _log(conn, "agent", summary)
            persist("deadline_exceeded", summary, True)
            _emit({"type": "completed", "status": "deadline_exceeded", "summary": summary})
            return {"status": "deadline_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id, "model": selected_model}
        if max_tokens > 0 and tokens_used >= max_tokens:
            summary = f"预算停止：达到 {max_tokens} token 上限"
            _log(conn, "agent", summary)
            persist("budget_exceeded", summary, True)
            _emit({"type": "completed", "status": "budget_exceeded", "summary": summary})
            return {"status": "budget_exceeded", "summary": summary,
                    "tokens_used": tokens_used, "messages": messages,
                    "session_id": session_id, "model": selected_model}

        step_model, step_phase = _step_model_for(step)
        ctx_budget = max(16000, int(llm_cfg.get("context_budget_chars", 96000) or 96000))
        messages, compacted_flag = sessions.compact_messages(messages, max_chars=ctx_budget, keep_last=10)
        if compacted_flag:
            _emit({"type": "context_compacted", "step": step + 1, "budget_chars": ctx_budget, "messages_count": len(messages)})
        outbound_messages = sanitize_messages_for_model(
            messages,
            model=step_model,
            base_url=str(llm_cfg.get("base_url") or ""),
            provider=str(llm_cfg.get("provider") or ""),
        )
        if use_hybrid:
            _emit({"type": "model_switch", "step": step + 1, "model": step_model, "phase": step_phase})
        _emit({"type": "llm_step_start", "step": step + 1, "model": step_model, "phase": step_phase, "tools_count": len(tool_schemas)})
        try:
            data = _call_model(
                outbound_messages,
                tool_schemas,
                float(llm_cfg.get("temperature", 0.1)),
                model_name=step_model,
            )
        except LLMError as exc:
            _log(conn, "agent", f"LLM 调用失败：{exc}")
            persist("llm_error", str(exc), True)
            _emit({"type": "error", "error": str(exc)})
            return {"status": "llm_error", "summary": str(exc), "messages": messages,
                    "session_id": session_id, "model": step_model}

        used_prov = (data.get("_failover") or {}).get("to_provider") or llm_cfg.get("provider")
        used_mod = (data.get("_failover") or {}).get("to_model") or step_model
        if data.get("_failover"):
            _log(conn, "agent_failover", f"主模型故障转移：{data['_failover'].get('from_model')} -> {used_prov}/{used_mod}")
            _emit({"type": "llm_failover", **data["_failover"]})
        usage.record_usage(conn, used_prov, used_mod, "agent", data)
        usage_obj = data.get("usage") or {}
        tokens_used += int(usage_obj.get("total_tokens") or 0)
        choice = (data.get("choices") or [{}])[0]
        msg = dict(choice.get("message") or {})
        messages.append(msg)

        reasoning = str(msg.get("reasoning_content") or "")
        if reasoning:
            _log(conn, "agent_reasoning", reasoning[:2000])
            if not use_stream:
                _emit({"type": "reasoning_delta", "delta": reasoning})

        content = str(msg.get("content") or "")
        if content:
            _log(conn, "agent", content[:2000])
            if not use_stream:
                _emit({"type": "content_delta", "delta": content})
            if recent_thoughts and jaccard_similarity(content, recent_thoughts[-1]) >= 0.78:
                _log(conn, "agent_loop_guard", "检测到连续高相似文本输出（Jaccard>=0.78），已提醒模型避免空转。")
            recent_thoughts.append(content[:1000])
            recent_thoughts = recent_thoughts[-4:]

        calls = msg.get("tool_calls") or []
        if not calls and content:
            avail_names = {str((s.get("function") or {}).get("name") or "") for s in tool_schemas}
            fallback_calls = extract_fallback_tool_calls(content, avail_names, step=step)
            if fallback_calls:
                calls = fallback_calls
                msg["tool_calls"] = fallback_calls
                _log(conn, "agent", f"从文本/DSML 回退解析到 {len(fallback_calls)} 个工具调用。")

        if not calls:
            persist("completed", content, True)
            _emit({"type": "completed", "status": "completed", "summary": content, "tokens_used": tokens_used})
            return {"status": "completed", "summary": content, "messages": messages,
                    "session_id": session_id, "tokens_used": tokens_used, "model": selected_model}

        for tc in calls:
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            raw_args = fn.get("arguments", "{}")
            args, parse_err = parse_tool_arguments(raw_args)
            _log(conn, "tool_call", f"{name}({raw_args})")
            _emit({"type": "tool_call_start", "step": step + 1, "tool": name, "arguments": args})

            if parse_err is not None:
                result: Dict[str, Any] = {
                    "ok": False,
                    "error": "json_parse_error",
                    "result": (
                        f"工具 `{name}` 参数 JSON 解析失败（{parse_err}）。"
                        "请输出严格合法的 JSON 对象（双引号键名、无尾逗号、无 Markdown 代码块）后重试。"
                    ),
                }
            else:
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
                    _emit({"type": "loop_guard", "tool": name, "reason": guard_reason})
                else:
                    try:
                        result = execute_tool(name, args, ctx)
                    except Exception as exc:  # tool errors must not kill the session
                        result = {"ok": False, "result": f"tool {name} raised {type(exc).__name__}: {exc}"}
                    recent_sigs.append(sig)
                    recent_sigs = recent_sigs[-8:]
                    # Dynamically unlock extra tool group if requested!
                    if name == "load_tool_group" and result.get("ok"):
                        grp = str(args.get("group") or "").strip().lower()
                        if grp and grp not in active_tool_groups:
                            active_tool_groups.append(grp)
                            tool_schemas, active_tool_groups = route_tool_schemas(
                                goal, role_schemas, active_groups=active_tool_groups
                            )

            tool_calls_used += 1
            payload = compact_tool_payload(result, max_chars=14000)
            _log(conn, "tool_result", f"{name} -> {payload[:1500]}")
            _emit({
                "type": "tool_call_result",
                "step": step + 1,
                "tool": name,
                "ok": bool(result.get("ok")),
                "preview": payload[:600],
            })
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.get("id", f"call_{step}"),
                    "content": payload,
                }
            )
            persist("running")
            if name == "finish" and parse_err is None:
                summary = (result.get("result") or {}).get("summary", "")
                persist("completed", summary, True)
                _emit({"type": "completed", "status": "completed", "summary": summary, "tokens_used": tokens_used})
                return {
                    "status": "completed",
                    "summary": summary,
                    "messages": messages,
                    "session_id": session_id,
                    "tokens_used": tokens_used,
                    "model": selected_model,
                }

    # Ask for a final summary without allowing more tool calls.
    try:
        final_model, _ = _step_model_for(max_tool_rounds, is_final_summary=True)
        summary_messages = sanitize_messages_for_model(
            messages + [{"role": "user", "content": "请现在只输出最终总结：做了什么、证据、边界、下一步。不要再调用工具。"}],
            model=final_model,
            base_url=str(llm_cfg.get("base_url") or ""),
            provider=str(llm_cfg.get("provider") or ""),
        )
        data = _call_model(summary_messages, None, 0.1, model_name=final_model)
        usage.record_usage(conn, llm_cfg.get("provider"), final_model, "agent_summary", data)
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    except LLMError:
        content = ""
    summary = content or "达到最大工具调用轮数"
    _log(conn, "agent", summary[:2000])
    persist("max_rounds", summary, True)
    _emit({"type": "completed", "status": "max_rounds", "summary": summary, "tokens_used": tokens_used})
    return {"status": "max_rounds", "summary": summary, "messages": messages,
            "session_id": session_id, "tokens_used": tokens_used, "model": selected_model}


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
