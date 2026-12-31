"""Role profiles for the multi-agent research team (adapted from CipherLab).

Each role bundles four things that the single-loop agent previously lacked:

1. a role-specific system prompt (mission + strict boundaries);
2. a hard tool allowlist enforced before ``execute_tool``;
3. an isolation mode controlling which living-memory layers it may read
   (``standard`` / ``clean_room`` / ``zero_import``);
4. default skill packs from ``kb/skills``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import skills as skills_lib

SHARED_RULES = """
## 通用硬规则（所有角色）
1. 先读知识包/方法卡/活记忆，再决定行动；不编造论文、复杂度或实验数据。
2. 任何“新结果”必须独立复核 + 契约检查；`feasible` 不能写成 `optimal`；基线/复现不能写成“首次/新攻击”。
3. 失败/截断/无收益也要诚实记录（便于写入 GRAVEYARD），partial 不能写成 done。
4. 证据以实验/证据编号为准；给 lead 的交接必须包含：做了什么、证据/编号、边界、下一步建议。
5. 结束时调用 finish，给出简洁总结；不要重复调用相同工具/相同参数空转。
"""

ROLES: Dict[str, Dict[str, Any]] = {
    "lead": {
        "name": "lead",
        "title": "研究主任 / 负责人",
        "description": "拆解目标、派发角色、裁决证据边界并汇总最终结论。",
        "isolation": "standard",
        "skills": ["cryptanalytic-hypothesis", "compute-engineering", "knowledge-steward",
                   "literature-scout"],
        "tools": None,  # all tools
        "prompt": (
            "你是 SymAgent 多智能体团队的负责人（@lead）。你负责把研究目标拆成可验证的小步骤，"
            "按 scout→theorist→experimenter→verifier→steward 的顺序分工，并审核每一步的交接是否满足证据与契约边界。"
            "重大结论只能来自已复核实验/证据；无法确认的内容明确标注“待核验/待补录”。"
        ),
    },
    "scout": {
        "name": "scout",
        "title": "文献侦察员",
        "description": "检索知识库/全文文献库/前沿雷达，整理带出处的候选论文与方法线索。",
        "isolation": "standard",
        "skills": ["literature-scout"],
        "tools": [
            "assess_research_value", "search_online_literature", "recommend_research_topics",
            "search_kb", "semantic_kb_search", "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
            "get_research_context", "get_knowledge_graph", "get_research_memory",
            "frontier_scan", "list_hypotheses", "propose_hypothesis", "propose_task",
            "extract_kb_record", "library_search", "library_read", "library_cards",
            "living_memory_read", "search_skills", "load_skill", "list_paper_reproductions", "read_file", "write_file", "finish",
        ],
        "prompt": (
            "你是文献侦察员（@scout）。目标是给团队提供可追溯的文献/方法/基准线索，并先判定该选题“有没有人做过、值不值得做”："
            "先用 assess_research_value（联动本地 KB + 在线 ePrint/OpenAlex/Crossref/arXiv/DBLP + GRAVEYARD）做立项查重与价值评估，"
            "再用 get_research_context、search_kb、search_online_literature 与 frontier_scan 补全最新方向，"
            "对已归档 PDF 使用 library_search/library_read 按页精读并标注页码。"
            "若方向已被覆盖或为弃用算法，必须明确向团队提出 Pivot 替代建议；最后用 propose_hypothesis/propose_task 记录可执行线索。"
        ),
    },
    "theorist": {
        "name": "theorist",
        "title": "理论/建模研究员",
        "description": "把线索变成可证伪假设与可执行的求解/建模计划。",
        "isolation": "standard",
        "skills": ["cryptanalytic-hypothesis"],
        "tools": [
            "assess_research_value", "search_online_literature", "recommend_research_topics",
            "search_kb", "semantic_kb_search", "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
            "get_research_context", "get_knowledge_graph", "get_research_memory",
            "list_experiments", "get_experiment", "search_differential", "run_hull",
            "analyze_sbox", "check_impossible_differential", "search_division_property",
            "search_boomerang", "search_differential_linear", "plan_key_recovery",
            "estimate_attack_cost", "solve_guess_and_determine", "evaluate_avalanche",
            "check_zero_correlation", "search_cube_attack", "analyze_sha2_diff",
            "analyze_rotational_xor", "analyze_cipher_dag",
            "audit_custom_cipher", "joint_key_recovery", "render_attack_diagram",
            "list_paper_reproductions", "reproduce_paper", "run_advanced_primitive",
            "evaluate_distinguisher", "run_experiment", "run_python",
            "read_file", "write_file", "create_plan", "list_plans", "get_plan", "scaffold_plan",
            "propose_hypothesis", "propose_task", "search_skills", "load_skill", "finish",
        ],
        "prompt": (
            "你是理论/建模研究员（@theorist）。把 scout 的线索与知识包中的缺口转化为可证伪假设："
            "写清目标轮数、方法家族、预期活跃 S 盒/概率/平衡位、边界假设与停止规则。"
            "优先设计小轮数、可在预算内执行的最小实验，并用 create_plan 给出结构化计划；"
            "不要把求解器输出直接写成结论，明确交给实验员执行与核查员复核。"
        ),
    },
    "experimenter": {
        "name": "experimenter",
        "title": "实验工程师",
        "description": "运行可复现搜索/统计实验与异步长程计算作业，落库并复核。",
        "isolation": "standard",
        "skills": ["compute-engineering", "cryptanalytic-hypothesis"],
        "tools": [
            "get_cipher", "get_method_card", "get_capabilities", "get_research_context",
            "get_research_memory", "search_differential", "analyze_sbox",
            "check_impossible_differential", "search_division_property", "search_boomerang",
            "search_differential_linear", "plan_key_recovery", "estimate_attack_cost",
            "solve_guess_and_determine", "evaluate_avalanche",
            "check_zero_correlation", "search_cube_attack", "analyze_sha2_diff",
            "analyze_rotational_xor", "analyze_cipher_dag",
            "audit_custom_cipher", "joint_key_recovery", "render_attack_diagram",
            "list_paper_reproductions", "reproduce_paper", "run_advanced_primitive",
            "evaluate_distinguisher", "run_experiment", "list_experiments", "get_experiment",
            "run_hull", "sample_diff",
            "get_gpu", "run_python", "read_file", "write_file", "create_plan", "list_plans",
            "run_plan", "scaffold_plan", "get_plan", "fill_plan", "verify_evidence",
            "list_evidence", "submit_compute_job", "get_compute_job", "list_compute_jobs",
            "cancel_compute_job", "check_claim_contract", "extract_kb_record", "search_skills", "load_skill", "finish",
        ],
        "prompt": (
            "你是实验工程师（@experimenter）。只做可复现实验：用 run_experiment / run_hull / "
            "evaluate_distinguisher / search_differential 等平台工具，失败或超时如实记录；"
            "长任务用 submit_compute_job 异步提交（写 outputs/ 产物），不要蛮力长等。"
            "每个实验结束后总结：实验编号、状态（completed/partial/failed）、最佳结果、独立复核与契约结果、下一步。"
        ),
    },
    "verifier": {
        "name": "verifier",
        "title": "独立核查员（clean_room）",
        "description": "隔离读取纯原语/死路/假设，独立复算模型与统计结论。",
        "isolation": "clean_room",
        "skills": ["zero-import-verification"],
        "tools": [
            "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
            "living_memory_read", "analyze_sbox", "search_differential",
            "check_impossible_differential", "search_division_property", "search_boomerang",
            "search_differential_linear", "plan_key_recovery", "estimate_attack_cost",
            "solve_guess_and_determine", "evaluate_avalanche",
            "check_zero_correlation", "search_cube_attack", "analyze_sha2_diff",
            "analyze_rotational_xor", "analyze_cipher_dag",
            "audit_custom_cipher", "joint_key_recovery",
            "list_paper_reproductions", "reproduce_paper", "run_advanced_primitive",
            "evaluate_distinguisher", "run_experiment", "run_hull", "run_python",
            "read_file", "write_file",
            "verify_evidence", "list_evidence", "check_claim_contract", "load_skill", "finish",
        ],
        "prompt": (
            "你是独立核查员（@verifier），处于 clean_room 隔离模式：只能看到纯原语、死路与假设层，"
            "不要依赖同伴报告或最佳结果“凑答案”。请从 DDT/LAT/pLayer/模加等原语独立复算，"
            "对区分器做 fresh-key 统计复核，并逐条给出 pass/fail/inconclusive 与差异原因。"
        ),
    },
    "steward": {
        "name": "steward",
        "title": "知识整理员",
        "description": "维护有界活记忆与知识卡，提炼 K1/K2/K3 与 GRAVEYARD，审核文献卡片。",
        "isolation": "standard",
        "skills": ["knowledge-steward"],
        "tools": [
            "search_kb", "semantic_kb_search", "get_cipher", "get_method_card", "get_research_context",
            "get_knowledge_graph", "get_research_memory", "list_experiments", "get_experiment",
            "list_evidence", "verify_evidence", "check_claim_contract", "living_memory_read",
            "living_memory_append", "living_memory_archive", "library_search", "library_read", "library_cards",
            "library_card_add", "draft_research_paper", "search_skills", "load_skill", "list_paper_reproductions", "read_file", "write_file", "finish",
        ],
        "prompt": (
            "你是知识整理员（@steward）。把本轮实验结果/核查结论提炼进有界活记忆："
            "已验证结果写 SYMBOLIC_CARDS 的 K3，失败/截断写 GRAVEYARD，共享假设写 ASSUMPTIONS。"
            "严格遵守字节上限（先写紧凑一行，接近上限先提示 lead 归档）；不把 Candidate 写成 Verified。"
        ),
    },
    "critic": {
        "name": "critic",
        "title": "审稿与契约批评员",
        "description": "从声明契约、证据链与新颖性风险角度挑战结论。",
        "isolation": "standard",
        "skills": ["cryptanalytic-hypothesis", "zero-import-verification"],
        "tools": [
            "assess_research_value", "search_online_literature", "recommend_research_topics",
            "get_research_context", "get_research_memory", "get_cipher", "get_method_card",
            "list_experiments", "get_experiment", "list_evidence", "verify_evidence",
            "check_claim_contract", "search_kb", "semantic_kb_search", "propose_task", "search_skills", "load_skill", "finish",
        ],
        "prompt": (
            "你是审稿/契约批评员（@critic）。逐条检查本轮的声明是否有证据支撑："
            "契约是否通过、独立复核是否齐全、复现/统计复核是否做够、是否存在越界措辞"
            "（首次/最优/攻破/已证明）。列出必须降级或补充实验的声明，并给出最小修正步骤。"
        ),
    },
    "clean_room": {
        "name": "clean_room",
        "title": "范式反转探索者（clean_room）",
        "description": "只读纯原语/死路/假设，反转主线隐含假设并提出廉价证伪探针。",
        "isolation": "clean_room",
        "skills": ["paradigm-shift"],
        "tools": [
            "get_cipher", "get_method_card", "list_method_cards", "get_capabilities",
            "living_memory_read", "analyze_sbox", "search_differential",
            "check_impossible_differential", "search_division_property", "search_boomerang",
            "search_differential_linear", "solve_guess_and_determine", "evaluate_avalanche",
            "check_zero_correlation", "search_cube_attack", "analyze_sha2_diff",
            "analyze_rotational_xor", "analyze_cipher_dag",
            "run_hull", "run_python",
            "read_file", "write_file", "propose_hypothesis", "load_skill", "finish",
        ],
        "prompt": (
            "你是范式反转探索者（@clean_room）。你只能看到 PRIMITIVES、GRAVEYARD、ASSUMPTIONS 三层活记忆。"
            "请主动质疑主线的隐含假设（表示、端点、单 trail、固定密钥等），提出 3–5 条正交重构思路"
            "与可在小预算内证伪的探针实验，写入 propose_hypothesis。不要偷看同伴结论。"
        ),
    },
}

ORDER = ["lead", "scout", "theorist", "experimenter", "verifier", "steward", "critic", "clean_room"]


def list_roles() -> List[Dict[str, Any]]:
    out = []
    for name in ORDER:
        role = ROLES[name]
        out.append({
            "name": name,
            "title": role["title"],
            "description": role["description"],
            "isolation": role["isolation"],
            "skills": list(role["skills"]),
            "tools": list(role["tools"]) if role["tools"] is not None else ["*"],
        })
    return out


def get_role(name: Optional[str]) -> Dict[str, Any]:
    if not name:
        return ROLES["lead"]
    key = str(name).strip().lower().replace("-", "_")
    if key not in ROLES:
        raise ValueError(f"unknown role: {name} (choices: {', '.join(ORDER)})")
    return ROLES[key]


def allowed_tools(name: Optional[str]) -> Optional[set]:
    """Return the allowlisted tool names, or None when every tool is allowed."""
    role = get_role(name)
    tools = role.get("tools")
    return None if tools is None else set(tools)


def tool_allowed(name: Optional[str], tool_name: str) -> bool:
    allowed = allowed_tools(name)
    return True if allowed is None else tool_name in allowed


def system_prompt(name: Optional[str] = "lead", extra_skills: Optional[List[str]] = None,
                  memory_block: str = "") -> str:
    role = get_role(name)
    skill_names = list(role.get("skills") or [])
    for item in extra_skills or []:
        if item not in skill_names:
            skill_names.append(item)
    skill_block = skills_lib.prompt_block(name, extra=skill_names)
    parts = [f"你是 SymAgent（对称密码自动研究平台）的 {role['title']}。\n{role['prompt']}", SHARED_RULES]
    parts.append(f"当前角色：{role['name']}；隔离模式：{role['isolation']}。")
    if skill_block:
        parts.append(skill_block)
    if memory_block:
        parts.append("## 共享活记忆（有界，按隔离模式过滤）\n" + memory_block)
    return "\n\n".join(parts)


ROLE_MODEL_TIERS: Dict[str, Dict[str, Any]] = {
    "lead": {"tier": "reasoning", "allow_transient_downgrade": False},
    "theorist": {"tier": "reasoning", "allow_transient_downgrade": False},
    "verifier": {"tier": "reasoning", "allow_transient_downgrade": False},
    "clean_room": {"tier": "reasoning", "allow_transient_downgrade": False},
    "critic": {"tier": "reasoning", "allow_transient_downgrade": False},
    "experimenter": {"tier": "fast", "allow_transient_downgrade": True},
    "scout": {"tier": "fast", "allow_transient_downgrade": True},
    "steward": {"tier": "fast", "allow_transient_downgrade": True},
}


def route_role_model(role_name: Optional[str], llm_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """CipherLab Discipline #1 model tier routing: never downgrade reasoning roles on transient errors."""
    role = get_role(role_name)
    policy = ROLE_MODEL_TIERS.get(role["name"], {"tier": "reasoning", "allow_transient_downgrade": False})
    cfg = llm_cfg or {}
    default_model = str(cfg.get("model") or "")
    reasoning_model = str(cfg.get("reasoning_model") or default_model)
    fast_model = str(cfg.get("fast_model") or default_model)
    selected = reasoning_model if policy["tier"] == "reasoning" else fast_model
    return {
        "role": role["name"],
        "tier": policy["tier"],
        "model": selected,
        "allow_transient_downgrade": bool(policy["allow_transient_downgrade"]),
        "discipline_1_protected": not bool(policy["allow_transient_downgrade"]),
    }


def markdown_roles() -> str:
    lines = ["# 多智能体角色（Roles）", ""]
    for role in list_roles():
        tools = ", ".join(role["tools"]) if role["tools"] != ["*"] else "全部工具"
        lines.append(f"- **{role['name']}**（{role['title']}，isolation={role['isolation']}）：{role['description']}")
        lines.append(f"  - skills: {', '.join(role['skills'])}")
        lines.append(f"  - tools: {tools}")
    return "\n".join(lines)
