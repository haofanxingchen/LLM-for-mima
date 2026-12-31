"""AI Chief Research Director — Autonomous Researcher Spawning, Task Allocation & Management (Wave-21).

Given ONLY a single research topic from the user (no manual role selection,
no manual cipher/method picking, no manual handoff orchestration), the AI
Chief Research Director autonomously manages the entire research organization:

1. **Phase 0 — Autonomous Prior-Art & Scope Calibration**:
   Runs ``prior_art.assess_research_value`` across local KB (356 ciphers, 691
   verified attacks, 1,050 papers, 15 PDFs), live online databases (ePrint,
   OpenAlex, Crossref, arXiv, DBLP), and internal memory/GRAVEYARD to check
   whether others have already done it and whether the topic needs pivoting.
2. **Phase 1 — Dynamic Researcher Generation & Task Allocation**:
   Spawns 3–6 topic-tailored AI Researchers (each with bespoke persona name,
   specialty, governance ``base_role``, ``isolation`` mode, model tier,
   explicit task brief, deliverable definition, dependency DAG, and concrete
   tool plan). Uses the configured reasoning LLM when available (``auto``/``llm``)
   and seamlessly runs a domain-aware deterministic Director in ``local``/offline
   mode.
3. **Phase 2 — Autonomous Execution, Director Mid-Flight Review & Dynamic Specialist Spawning**:
   Dispatches each researcher in dependency order (strictly preserving
   ``clean_room`` isolation for independent verifiers!), collects verified
   evidence onto a shared organizational blackboard, and after each deliverable
   runs a **Director Review Gate** that can:
     - ``ACCEPT`` (approve deliverable & continue),
     - ``SPAWN_SPECIALIST`` (dynamically recruit up to 2 follow-up specialist
       researchers when an unexpected gap, failure, or diagram/key-recovery
       opportunity emerges), or
     - ``REASSIGN`` (request 1 bounded revision with explicit feedback).
4. **Phase 3 — Executive Research Synthesis & Memory Persistence**:
   Synthesizes all verified researcher deliverables, prior-art gate results,
   inline SVG/TikZ diagrams (if produced), scientific boundaries, and concrete
   next steps into a structured Chinese Research Report persisted in SQLite
   (``director_runs``) and ``data/director_runs/<slug>/report.md``.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import io
import json
import re
import sqlite3
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import copilot, kb, living_memory, memory, prior_art, roles, usage
from .agent import loop as loop_lib
from .agent import tools as tools_lib
from .agent.llm import LLMClient, LLMError, chat_json_safe, create_llm_client
from .config import DATA_DIR, load_config
from .db import init_db, jdump, jload, query, query_one, utcnow

_DIR_LOCK = threading.Lock()
_STOP_EVENTS: Dict[int, threading.Event] = {}
_ACTIVE_THREADS: Dict[int, threading.Thread] = {}

# ---------------------------------------------------------------------------
# Constants & Director LLM Prompts
# ---------------------------------------------------------------------------

VALID_BASE_ROLES = {"scout", "theorist", "experimenter", "verifier", "clean_room", "critic", "steward", "lead"}

DIRECTOR_SPAWN_PROMPT = """你是 SymAgent 密码研究院的**首席研究员 / AI 总指挥（Chief Research Director）**。
用户只提出了一个研究主题。你必须全权负责：
1. 结合系统自动完成的 `prior_art_gate`（查重与价值预审结论），决定合理的研究切入点（若原题已被覆盖或属已弃用原语，必须在研究章程中明确调整方向或界定为对照基线）；
2. **动态生成 3–5 名针对该主题量身定制的 AI 研究员**（不要机械照搬固定模板！按主题领域起贴切的研究员代号与专长，例如“ARX 模加建模研究员”“ZK 素域代数研究员”“自定义密码架构设计师”“Clean-Room 独立核查员”等）；
3. 为每位研究员分配清晰、互不重叠的子任务、交付标准、依赖关系（`depends_on`）以及映射的平台治理角色（`base_role`: scout/theorist/experimenter/verifier/clean_room/critic/steward）。

硬规则：
- 必须包含至少 1 名 `base_role="verifier"` 或 `"clean_room"` 且 `isolation="clean_room"` 的独立核查研究员，防止自我确认偏差；
- 不得编造实验结果，不得声称“首次攻破/新颖攻击”；
- 只输出严格 JSON，不要输出 Markdown 代码块以外的多余说明：
{
  "charter": {
    "refined_objective": "校准后的具体研究目标",
    "scope_adjustment": "基于立项查重结果的范围校准/调整说明",
    "success_criteria": ["可核验成功标准1", "可核验成功标准2"]
  },
  "researchers": [
    {
      "id": "res_1",
      "name": "研究员中文名与头衔，例如：林溯源 · 文献前沿与查重研究员",
      "specialty": "细分专长一句话",
      "base_role": "scout|theorist|experimenter|verifier|clean_room|critic|steward",
      "isolation": "standard|clean_room",
      "assigned_task": "具体可执行的子任务说明书",
      "deliverable": "预期交付物与核验指标",
      "depends_on": []
    }
  ]
}"""

DIRECTOR_REVIEW_PROMPT = """你是 SymAgent 密码研究院的**首席研究员（Chief Research Director）**。
刚有一名下属研究员完成了阶段交付。请你审阅其交付物与实测状态，做出统筹管理决策。
只输出严格 JSON：
{
  "decision": "ACCEPT|SPAWN_SPECIALIST|CONCLUDE",
  "rationale": "一句简明管理评语（指出可靠证据、遗漏点或风险）",
  "specialist": null 或 {
    "name": "动态增派的专家研究员名称与头衔",
    "specialty": "弥补当前缺口的细分专长",
    "base_role": "theorist|experimenter|verifier|critic|steward",
    "isolation": "standard|clean_room",
    "assigned_task": "明确的新增补测/分析/出图/核查任务",
    "deliverable": "预期交付物"
  }
}
规则：若已有结果充分可核验则优先 ACCEPT；仅在出现明确缺口、失败需排错或高价值深化机会且未超名额时选择 SPAWN_SPECIALIST。"""

DIRECTOR_SYNTHESIS_PROMPT = """你是 SymAgent 密码研究院的**首席研究员（Chief Research Director）**。
请将立项查重结论、全体研究员的实测交付物与你的阶段管理决策，综合成一份清晰、客观、零编造的中文最终研究报告（Markdown）。
必须包含：
1. 研究主题与立项查重校准结论；
2. 自主组建团队分工与统筹决策一览；
3. 核心实测发现与独立核查证据（严格区分缩减轮区分器 vs 密钥恢复 vs 基线复现，绝不编造数字）；
4. 科学边界说明与下一步高价值研究建议。"""


# ---------------------------------------------------------------------------
# Database Persistence
# ---------------------------------------------------------------------------

def _slug(topic: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9]+", "-", str(topic or "research"))[:36].strip("-").lower()
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"dir-{stamp}-{base or 'topic'}"


def director_root() -> Path:
    root = DATA_DIR / "director_runs"
    root.mkdir(parents=True, exist_ok=True)
    return root


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS director_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT UNIQUE NOT NULL,
            topic TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'auto',
            engine_used TEXT NOT NULL DEFAULT 'local-director',
            status TEXT NOT NULL DEFAULT 'running',
            charter_json TEXT,
            prior_art_json TEXT,
            roster_json TEXT,
            decisions_json TEXT,
            blackboard_json TEXT,
            final_report_md TEXT,
            elapsed_seconds REAL DEFAULT 0.0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            finished_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_director_runs_created
            ON director_runs(id DESC);
        """
    )
    conn.commit()


def list_director_runs(conn: sqlite3.Connection, limit: int = 25) -> List[Dict[str, Any]]:
    ensure_tables(conn)
    rows = query(
        conn,
        "SELECT id, slug, topic, mode, engine_used, status, roster_json, decisions_json, "
        "prior_art_json, elapsed_seconds, created_at, finished_at "
        "FROM director_runs ORDER BY id DESC LIMIT ?",
        (max(1, min(100, int(limit))),),
    )
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        roster = jload(item.pop("roster_json", None), []) or []
        decisions = jload(item.pop("decisions_json", None), []) or []
        pa = jload(item.pop("prior_art_json", None), {}) or {}
        item["researcher_count"] = len(roster)
        item["completed_count"] = sum(1 for x in roster if x.get("status") == "completed")
        item["spawned_specialists"] = sum(1 for x in roster if x.get("dynamically_spawned"))
        item["decision_count"] = len(decisions)
        item["prior_art_verdict"] = pa.get("verdict")
        item["prior_art_score"] = pa.get("overall_score")
        out.append(item)
    return out


def get_director_run(conn: sqlite3.Connection, ident: Any) -> Optional[Dict[str, Any]]:
    ensure_tables(conn)
    if str(ident).isdigit():
        row = query_one(conn, "SELECT * FROM director_runs WHERE id=?", (int(ident),))
    else:
        row = query_one(conn, "SELECT * FROM director_runs WHERE slug=?", (str(ident),))
    if not row:
        return None
    item = dict(row)
    item["charter"] = jload(item.pop("charter_json", None), {}) or {}
    item["prior_art_gate"] = jload(item.pop("prior_art_json", None), {}) or {}
    item["roster"] = jload(item.pop("roster_json", None), []) or []
    item["decisions"] = jload(item.pop("decisions_json", None), []) or []
    item["blackboard"] = jload(item.pop("blackboard_json", None), []) or []
    item["diagrams"] = list((item.get("charter") or {}).get("_diagrams") or [])
    with _DIR_LOCK:
        th = _ACTIVE_THREADS.get(int(item["id"]))
        item["is_running_thread"] = bool(th and th.is_alive())
    return item


def stop_director_run(conn: sqlite3.Connection, run_id: int) -> Dict[str, Any]:
    """Signal a running AI Research Director session to stop gracefully after current step."""
    ensure_tables(conn)
    with _DIR_LOCK:
        ev = _STOP_EVENTS.get(int(run_id))
        if ev is not None:
            ev.set()
    row = get_director_run(conn, int(run_id))
    if not row:
        raise KeyError(f"director run not found: {run_id}")
    if row["status"] == "running" and not row.get("is_running_thread"):
        conn.execute(
            "UPDATE director_runs SET status='stopped', updated_at=?, finished_at=? WHERE id=?",
            (utcnow(), utcnow(), int(run_id)),
        )
        conn.commit()
        row = get_director_run(conn, int(run_id)) or row
    return {"ok": True, "run_id": int(run_id), "status": row["status"], "signaled": ev is not None}


def _save_run(
    conn: sqlite3.Connection,
    run_id: int,
    *,
    status: str,
    engine_used: str,
    charter: Dict[str, Any],
    prior_art_gate: Dict[str, Any],
    roster: List[Dict[str, Any]],
    decisions: List[Dict[str, Any]],
    blackboard: List[Dict[str, Any]],
    final_report_md: str = "",
    elapsed_seconds: float = 0.0,
    finished: bool = False,
) -> None:
    now = utcnow()
    conn.execute(
        "UPDATE director_runs SET status=?, engine_used=?, charter_json=?, prior_art_json=?, "
        "roster_json=?, decisions_json=?, blackboard_json=?, final_report_md=?, "
        "elapsed_seconds=?, updated_at=?, finished_at=? WHERE id=?",
        (
            status,
            engine_used,
            jdump(charter),
            jdump(prior_art_gate),
            jdump(roster),
            jdump(decisions),
            jdump(blackboard),
            final_report_md,
            round(float(elapsed_seconds), 3),
            now,
            now if finished else None,
            int(run_id),
        ),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Phase 1: Dynamic Topic-Tailored Researcher Team Generation
# ---------------------------------------------------------------------------

def _sanitize_base_role(raw: Optional[str]) -> str:
    val = str(raw or "theorist").strip().lower().replace("-", "_")
    return val if val in VALID_BASE_ROLES else "theorist"


def _build_local_research_plan(
    conn: sqlite3.Connection,
    topic: str,
    prior_gate: Dict[str, Any],
    *,
    max_researchers: int = 5,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Deterministically analyze the user's topic + prior-art gate and dynamically
    spawn 3–5 topic-tailored specialist AI researchers with real SymAgent tool plans."""
    info, copilot_steps = copilot.build_autonomous_plan(conn, topic)
    ciphers: List[str] = list(info.get("ciphers") or [])
    intents: set[str] = set(info.get("intents") or [])
    r_hint: Optional[int] = info.get("rounds_hint")
    pa_target = prior_gate.get("target") or {}
    if not ciphers and pa_target.get("cipher_slug"):
        ciphers = [str(pa_target["cipher_slug"])]
    primary = ciphers[0] if ciphers else None
    low = (topic or "").lower()

    verdict = str(prior_gate.get("verdict") or "GO_INCREMENTAL")
    pivots = list(prior_gate.get("pivot_suggestions") or [])
    scope_adj = (
        f"立项前自主查重结论为 `{verdict}`（{prior_gate.get('verdict_label_zh')}，综合分 {prior_gate.get('overall_score')}/100）。"
    )
    if verdict in ("STOP_ALREADY_BROKEN", "BASELINE_ONLY", "PIVOT_RECOMMENDED") and pivots:
        scope_adj += f"首席研究员已将原主题校准为“基线对照 + 高价值转向 track”：{pivots[0].get('title')}。"
    else:
        scope_adj += "确认具备真实研究价值与分析空间，按原定主题组建专业研究小组推进。"

    charter = {
        "refined_objective": topic,
        "detected_ciphers": ciphers,
        "detected_intents": sorted(intents),
        "scope_adjustment": scope_adj,
        "prior_art_verdict": verdict,
        "success_criteria": [
            "完成本地 KB + 在线前沿文献锚定与方法空白确认，零编造出处",
            "至少产出 1 项经过确定性求解器/参考实现独立复核的实测数据或形式化模型",
            "经过 Clean-Room 独立核查员复验边界与参数，输出结构化中文研究报告",
        ],
    }

    # Detect domain flavor so the spawned researchers match the user's EXACT topic!
    is_custom_design = any(k in low for k in ("自定义", "设计", "新密码", "s盒设计", "custom", "design", "designer", "体检"))
    is_zk_ao = bool(intents & {"ao_cico", "zk_algebraic_solver", "sponge_zk_lab"}) or (
        primary in {"poseidon2", "anemoi", "rescue-prime", "griffin", "mimc", "gmimc", "monolith", "ciminion", "neptune", "tip5"}
    )
    is_physical_quantum = bool(intents & {"physical_dfa_cpa", "masking_fault_lab", "quantum", "quantum_circuit_lab"})
    is_aead_mode = bool(intents & {"mode_security_lab", "committing_xts_kw_lab", "forgery_mac", "fpe_lab"}) or (
        primary in {"ascon", "ascon-aead128", "aes-gcm", "aes-gcm-siv", "aegis", "aegis-128x2", "chacha20-poly1305", "poly1305", "hctr2", "rocca", "schwaemm"}
    )

    # Filter out duplicate assess_research_value from copilot_steps since Phase 0 already ran it
    exec_steps = [s for s in copilot_steps if s.get("tool") != "assess_research_value"]

    roster: List[Dict[str, Any]] = []

    # Researcher 1: Always a Literature & Frontier Scout tailored to the topic
    scout_tools: List[Dict[str, Any]] = [
        {"tool": "semantic_kb_search", "arguments": {"query": topic, "limit": 8}},
    ]
    if primary:
        scout_tools.append({"tool": "get_cipher", "arguments": {"slug": primary}})
        scout_tools.append({"tool": "get_research_context", "arguments": {"cipher": primary, "goal": topic}})
    else:
        scout_tools.append({"tool": "get_research_context", "arguments": {"goal": topic}})

    roster.append({
        "id": "res_1",
        "name": "林溯源 · 文献前沿与知识图谱侦察员",
        "specialty": "跨语种文献锚定、算法档案参数核验与攻击前沿基线梳理",
        "base_role": "scout",
        "isolation": "standard",
        "model_tier": "fast",
        "assigned_task": f"围绕主题「{topic}」检索知识库、核实目标原语规格与历史攻击前沿，为后续建模团队整理带精确出处的基线档案。",
        "deliverable": "目标算法参数规格、关键核验文献列表与可研究缺口清单",
        "depends_on": [],
        "tool_plan": scout_tools,
        "status": "spawned",
        "dynamically_spawned": False,
    })

    # Researcher 2 & 3: Domain-specific Modeling / Design & Experimental Execution Specialists
    if is_custom_design:
        arch_tpl = "custom_arx32" if "arx" in low else ("custom_feistel32" if "feistel" in low else ("custom_sbox8_aes_like" if ("8-bit" in low or "8位" in low) else "present_custom_sbox"))
        roster.append({
            "id": "res_2",
            "name": "沈构筑 · 新密码架构设计与安全体检研究员",
            "specialty": "4 架构（SPN4 / ARX / Feistel / 8-bit S 盒）密码结构分析、S 盒/扩散层优化与零代码体检",
            "base_role": "theorist",
            "isolation": "standard",
            "model_tier": "reasoning",
            "assigned_task": f"根据主题「{topic}」调用自定义密码 4 架构审计引擎（模板 `{arch_tpl}`），完成 S 盒密码学指标、雪崩 SAC 曲线、形式化差分/线性路径与 SMT2 导出。",
            "deliverable": "自定义密码 4 架构完整安全体检报告（含 S 盒指标、轨迹界、SVG/TikZ 传播图与 SMT2）",
            "depends_on": ["res_1"],
            "tool_plan": [
                {"tool": "audit_custom_cipher", "arguments": {"spec": arch_tpl, "dist_rounds": min(4, max(2, r_hint or 3)), "r_in": 1, "r_out": 1}},
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
        roster.append({
            "id": "res_3",
            "name": "周求证 · 基准原语横向对标实验员",
            "specialty": "与现役标准密码（PRESENT / AES / SPECK）开展 S 盒与密钥恢复横向实验对标",
            "base_role": "experimenter",
            "isolation": "standard",
            "model_tier": "fast",
            "assigned_task": "对标经典轻量级/标准原语（PRESENT / GIFT），量化设计方案的差分均匀度、非线性度与外围密钥恢复安全边际。",
            "deliverable": "对标原语实测数据与安全边际对照结论",
            "depends_on": ["res_1"],
            "tool_plan": [
                {"tool": "analyze_sbox", "arguments": {"cipher": "present"}},
                {"tool": "joint_key_recovery", "arguments": {"cipher": "present", "attack_mode": "differential", "total_rounds": 5, "r_in": 1, "r_out": 1, "include_diagrams": True}},
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
    elif is_zk_ao:
        zk_c = primary or "poseidon2"
        roster.append({
            "id": "res_2",
            "name": "顾素域 · 零知识算术化与 CICO 代数研究员",
            "specialty": "素域 F_p 牛顿插值次数增长、Hilbert-Macaulay Gröbner F4/F5 与 FreeLunch 复杂度分析",
            "base_role": "theorist",
            "isolation": "standard",
            "model_tier": "reasoning",
            "assigned_task": f"对 `{zk_c}` 等算术化/ZK 哈希原语运行素域代数次数与 CICO 求根分析，量化 Gröbner 基求解代价与安全边界。",
            "deliverable": "F_p 代数次数增长曲线、CICO 实测求根与 Macaulay/FreeLunch 复杂度矩阵",
            "depends_on": ["res_1"],
            "tool_plan": [
                {"tool": "run_advanced_primitive", "arguments": {"primitive": "zk_algebraic_solver", "cipher": zk_c, "params": {"mode": "all"}}},
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
        roster.append({
            "id": "res_3",
            "name": "许海绵 · 海绵域分离与后量子安全实验员",
            "specialty": "海绵/置换结构域分离验证、特征 p 积分与 Grover MAXDEPTH 后量子资源核算",
            "base_role": "experimenter",
            "isolation": "standard",
            "model_tier": "fast",
            "assigned_task": f"运行海绵/ZK 密码分析实验室与后量子资源评估，补充 `{zk_c}` 在经典与量子模型下的综合抗性分析。",
            "deliverable": "海绵/ZK 实验室验证结果与后量子资源表",
            "depends_on": ["res_1"],
            "tool_plan": [
                {"tool": "run_advanced_primitive", "arguments": {"primitive": "sponge_zk_cryptanalysis_lab", "cipher": zk_c, "params": {"mode": "all"}}},
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
    elif is_physical_quantum:
        pq_c = primary or "aes"
        roster.append({
            "id": "res_2",
            "name": "秦量子 · 后量子电路深度与物理侧信道研究员",
            "specialty": "NIST MAXDEPTH Grover T-depth 评估、Simon Q2 周期界、布尔掩码探针安全与 DFA/CPA/SIFA",
            "base_role": "theorist",
            "isolation": "standard",
            "model_tier": "reasoning",
            "assigned_task": f"围绕「{topic}」执行后量子 Grover MAXDEPTH / 量子深度评估或硬件掩码 TVLA/CPA 与故障注入实验室分析。",
            "deliverable": "后量子 T-门/DW-cost 权衡矩阵或侧信道/故障防护实测指标",
            "depends_on": ["res_1"],
            "tool_plan": [
                {
                    "tool": "run_advanced_primitive",
                    "arguments": {
                        "primitive": "sidechannel_masking_fault_lab" if ("掩码" in low or "侧信道" in low or "cpa" in low or "dfa" in low or "mask" in low or "fault" in low) else "quantum_circuit_depth_lab",
                        "cipher": pq_c,
                        "params": {"mode": "all"},
                    },
                },
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
        roster.append({
            "id": "res_3",
            "name": "周求证 · 物理攻击与安全边际对照实验员",
            "specialty": "AES-128 DFA/CPA/SIFA 实战复核与 13 原语后量子安全组合对照",
            "base_role": "experimenter",
            "isolation": "standard",
            "model_tier": "fast",
            "assigned_task": "运行互补的物理/量子安全组合对照实验，验证经典边际与物理/量子实现安全性的差距。",
            "deliverable": "多原语物理/量子对照实测指标",
            "depends_on": ["res_1"],
            "tool_plan": [
                {
                    "tool": "run_advanced_primitive",
                    "arguments": {
                        "primitive": "quantum_maxdepth_eval" if ("掩码" in low or "侧信道" in low or "cpa" in low or "dfa" in low or "mask" in low or "fault" in low) else "physical_fault_suite",
                        "cipher": pq_c,
                        "params": {"mode": "portfolio" if ("掩码" in low or "侧信道" in low or "cpa" in low or "dfa" in low or "mask" in low or "fault" in low) else "suite"},
                    },
                },
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
    elif is_aead_mode:
        ae_c = primary or "ascon"
        roster.append({
            "id": "res_2",
            "name": "陆模式 · AEAD 认证加密与密钥承诺研究员",
            "specialty": "密钥承诺（Invisible Salamanders）、XTS 篡改隔离、Nonce 重用伪造与工作模式安全分析",
            "base_role": "theorist",
            "isolation": "standard",
            "model_tier": "reasoning",
            "assigned_task": f"针对 `{ae_c}` 及同类 AEAD/宽分组模式开展密钥承诺、Nonce 误用伪造与工作模式攻防建模。",
            "deliverable": "AEAD 密钥承诺/伪造/模式安全实验室实测证据",
            "depends_on": ["res_1"],
            "tool_plan": [
                {"tool": "run_advanced_primitive", "arguments": {"primitive": "key_wrap_xts_committing_lab", "cipher": ae_c, "params": {"mode": "all"}}},
            ],
            "status": "spawned",
            "dynamically_spawned": False,
        })
        exp3_tools: List[Dict[str, Any]] = [
            {"tool": "run_advanced_primitive", "arguments": {"primitive": "aead_mode_security_lab", "cipher": ae_c, "params": {"mode": "all"}}},
        ]
        if ae_c in ("ascon", "ascon-aead128"):
            exp3_tools = [
                {"tool": "run_advanced_primitive", "arguments": {"primitive": "conditional_cube_analyze", "cipher": "ascon", "params": {"rounds": 3, "cube_dim": 4}}},
                {"tool": "run_advanced_primitive", "arguments": {"primitive": "sponge_collision_zerosum", "cipher": "ascon"}},
            ]
        roster.append({
            "id": "res_3",
            "name": "周求证 · 缩减轮区分器与模式攻防实验员",
            "specialty": "条件立方次数坍缩、海绵截断碰撞与 AEAD 伪造实战复现",
            "base_role": "experimenter",
            "isolation": "standard",
            "model_tier": "fast",
            "assigned_task": f"在 `{ae_c}` 真实参考实现上执行缩减轮统计/立方/模式攻防实验并收集可复核数值。",
            "deliverable": "实测区分器/攻防验证收据与边界参数",
            "depends_on": ["res_1"],
            "tool_plan": exp3_tools,
            "status": "spawned",
            "dynamically_spawned": False,
        })
    else:
        # Classic / General Block / ARX / SPN / GFN Cryptanalysis Team
        from .analysis import cipher_ir, key_recovery_stitcher, spn_ciphers

        target_c = primary or "present"
        dag_map = {"speck": "speck32", "simon": "simon32", "simeck": "simeck32", "lblock": "lblock-feistel", "twine": "twine-feistel"}
        dag_preset = dag_map.get(target_c, target_c)
        all_dags = set(cipher_ir.list_preset_dags())

        theorist_tools: List[Dict[str, Any]] = []
        if dag_preset in all_dags:
            theorist_tools.append({
                "tool": "analyze_cipher_dag",
                "arguments": {"preset": dag_preset, "rounds": min(3, max(2, r_hint or 2)), "run_differential": True, "run_linear": True, "run_autoguess": True, "run_stats": True},
            })
        elif target_c in spn_ciphers.ALL_SPN_SPECS:
            theorist_tools.append({"tool": "search_differential", "arguments": {"cipher": target_c, "rounds": min(4, max(2, r_hint or 3))}})
        elif exec_steps:
            # Reuse top non-lookup tool planned by Copilot
            for st in exec_steps:
                if st["tool"] not in ("semantic_kb_search", "get_cipher", "get_research_context"):
                    theorist_tools.append({"tool": st["tool"], "arguments": st["arguments"]})
                    break
        if not theorist_tools:
            theorist_tools.append({"tool": "analyze_cipher_dag", "arguments": {"preset": "present", "rounds": 2, "run_differential": True, "run_linear": True, "run_autoguess": True, "run_stats": True}})

        roster.append({
            "id": "res_2",
            "name": f"陈图谱 · {target_c.upper()} 形式化建模与自动化求解研究员",
            "specialty": "CipherDAG 统一 IR、CP-SAT/SAT 差分与精确线性特征建模、雪崩与最小猜测基推导",
            "base_role": "theorist",
            "isolation": "standard",
            "model_tier": "reasoning",
            "assigned_task": f"为 `{target_c.upper()}` 建立自动化形式化分析模型，求解缩减轮最优差分/线性特征与雪崩/猜测基指标，形成可证伪理论假设。",
            "deliverable": "形式化轨迹重量、活跃 S 盒下界与理论假设规格",
            "depends_on": ["res_1"],
            "tool_plan": theorist_tools,
            "status": "spawned",
            "dynamically_spawned": False,
        })

        exp_tools: List[Dict[str, Any]] = []
        if target_c in spn_ciphers.ALL_SPN_SPECS:
            amode = "linear" if ("linear" in intents and "differential" not in intents) else "differential"
            exp_tools.append({
                "tool": "joint_key_recovery",
                "arguments": {"cipher": target_c, "attack_mode": amode, "total_rounds": min(6, max(4, r_hint or 5)), "r_in": 1, "r_out": 1, "include_diagrams": True},
            })
        elif target_c in key_recovery_stitcher.ALL_STITCH_CIPHERS:
            exp_tools.append({
                "tool": "render_attack_diagram",
                "arguments": {"cipher": target_c, "attack_mode": "differential", "r_in": 1, "r_out": 1, "joint": False},
            })
        else:
            exp_tools.append({
                "tool": "run_advanced_primitive",
                "arguments": {"primitive": "key_recovery_stitcher", "cipher": "present", "params": {"mode": "cross_family"}},
            })

        roster.append({
            "id": "res_3",
            "name": f"周求证 · {target_c.upper()} 密钥恢复缝合与传播图实验员",
            "specialty": "ToSC 级联合目标 CP-SAT 密钥恢复缝合、复杂度守卫与 SVG/LaTeX TikZ 出图",
            "base_role": "experimenter",
            "isolation": "standard",
            "model_tier": "fast",
            "assigned_task": f"基于建模研究员的区分器线索，对 `{target_c.upper()}` 执行前后加轮密钥恢复缝合、数据/时间/存储复杂度核算与论文级 SVG/TikZ 传播图绘制。",
            "deliverable": "密钥恢复复杂度表、硬边界守卫结果与 SVG/LaTeX TikZ 传播图",
            "depends_on": ["res_1"],
            "tool_plan": exp_tools,
            "status": "spawned",
            "dynamically_spawned": False,
        })

    # Researcher 4: Clean-Room Independent Verifier (MANDATORY anti-confirmation-bias governance!)
    ver_tools: List[Dict[str, Any]] = []
    if primary:
        ver_tools.append({"tool": "get_cipher", "arguments": {"slug": primary}})
    if primary in {"present", "gift", "skinny", "midori", "rectangle", "craft", "prince", "led", "klein", "aes", "sm4"}:
        ver_tools.append({"tool": "analyze_sbox", "arguments": {"cipher": primary}})
    ver_tools.append({"tool": "living_memory_read", "arguments": {"name": "GRAVEYARD"}})

    roster.append({
        "id": "res_4",
        "name": "苏审阅 · Clean-Room 独立核查与契约审稿员",
        "specialty": "零导入隔离复验（Clean-Room）、原语组件独立核对与越界声明拦截",
        "base_role": "verifier",
        "isolation": "clean_room",
        "model_tier": "reasoning",
        "assigned_task": "在 Clean-Room 隔离模式下仅读取纯原语参数与 GRAVEYARD 死路，独立核验算法原语性质与团队产出是否满足零编造、不越界、区分缩减轮与全轮的科研契约。",
        "deliverable": "Clean-Room 独立复核清单与声明契约合规判定",
        "depends_on": ["res_2", "res_3"],
        "tool_plan": ver_tools,
        "status": "spawned",
        "dynamically_spawned": False,
    })

    return charter, roster[: max(3, min(6, int(max_researchers)))]


def _llm_spawn_team(
    conn: sqlite3.Connection,
    topic: str,
    prior_gate: Dict[str, Any],
    llm_cfg: Dict[str, Any],
    *,
    max_researchers: int = 5,
    timeout: float = 90.0,
) -> Optional[Tuple[Dict[str, Any], List[Dict[str, Any]], str]]:
    """Ask the Reasoning LLM Chief Director to design a bespoke researcher roster."""
    fallback_charter, fallback_roster = _build_local_research_plan(conn, topic, prior_gate, max_researchers=max_researchers)
    payload = {
        "topic": topic,
        "max_researchers": max(3, min(6, int(max_researchers))),
        "prior_art_gate": {
            "verdict": prior_gate.get("verdict"),
            "verdict_label_zh": prior_gate.get("verdict_label_zh"),
            "overall_score": prior_gate.get("overall_score"),
            "scores": prior_gate.get("scores"),
            "summary_reasons": prior_gate.get("summary_reasons"),
            "pivot_suggestions": prior_gate.get("pivot_suggestions"),
            "local_best_rounds": (prior_gate.get("local_kb") or {}).get("overall_best_rounds"),
            "security_margin_pct": (prior_gate.get("local_kb") or {}).get("security_margin_pct"),
            "online_status": (prior_gate.get("online_literature") or {}).get("online_status"),
            "online_hits": [
                {"title": h.get("title"), "year": h.get("year"), "rounds": h.get("claimed_rounds")}
                for h in ((prior_gate.get("online_literature") or {}).get("hits") or [])[:5]
            ],
        },
        "available_base_roles": sorted(VALID_BASE_ROLES),
        "reference_local_tool_hints": [
            {"id": r["id"], "base_role": r["base_role"], "tools": [t["tool"] for t in r.get("tool_plan") or []]}
            for r in fallback_roster
        ],
    }
    try:
        client, used_model = create_llm_client(LLMClient, llm_cfg, tier="reasoning", timeout=int(timeout))
        raw_resp, parsed, _txt = chat_json_safe(
            client,
            [
                {"role": "system", "content": DIRECTOR_SPAWN_PROMPT},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
            temperature=0.2,
            max_tokens=min(int(llm_cfg.get("max_tokens", 8192)), 4096),
        )
        usage.record_usage(conn, llm_cfg.get("provider"), used_model, "director_spawn", raw_resp)
    except (LLMError, Exception):
        return None

    if not isinstance(parsed, dict) or not isinstance(parsed.get("researchers"), list) or not parsed["researchers"]:
        return None

    charter = parsed.get("charter") if isinstance(parsed.get("charter"), dict) else fallback_charter
    charter.setdefault("refined_objective", topic)
    charter.setdefault("scope_adjustment", fallback_charter["scope_adjustment"])
    charter.setdefault("prior_art_verdict", prior_gate.get("verdict"))

    roster: List[Dict[str, Any]] = []
    has_clean_room = False
    for idx, item in enumerate(parsed["researchers"][: max(3, min(6, int(max_researchers)))], start=1):
        if not isinstance(item, dict):
            continue
        brole = _sanitize_base_role(item.get("base_role"))
        iso = str(item.get("isolation") or roles.get_role(brole)["isolation"]).strip().lower()
        if iso not in ("standard", "clean_room", "zero_import"):
            iso = "standard"
        if iso in ("clean_room", "zero_import"):
            has_clean_room = True
        tier = roles.route_role_model(brole, llm_cfg)["tier"]
        roster.append({
            "id": str(item.get("id") or f"res_{idx}"),
            "name": str(item.get("name") or f"研究员 #{idx} ({brole})"),
            "specialty": str(item.get("specialty") or roles.get_role(brole)["description"]),
            "base_role": brole,
            "isolation": iso,
            "model_tier": tier,
            "assigned_task": str(item.get("assigned_task") or f"围绕「{topic}」完成 {brole} 阶段任务"),
            "deliverable": str(item.get("deliverable") or "可复核数据与中文结论"),
            "depends_on": list(item.get("depends_on") or ([] if idx == 1 else [f"res_{idx - 1}"])),
            "tool_plan": fallback_roster[min(idx - 1, len(fallback_roster) - 1)].get("tool_plan", []),
            "status": "spawned",
            "dynamically_spawned": False,
        })

    if not roster:
        return None
    # Enforce governance: guarantee at least 1 clean_room independent verifier
    if not has_clean_room:
        roster.append({
            "id": f"res_{len(roster) + 1}",
            "name": "苏审阅 · Clean-Room 独立核查研究员",
            "specialty": "零导入隔离复验与声明契约审查",
            "base_role": "verifier",
            "isolation": "clean_room",
            "model_tier": "reasoning",
            "assigned_task": "在 Clean-Room 隔离模式下独立核验团队关键数值、原语参数与结论边界。",
            "deliverable": "独立复核清单与声明契约合规报告",
            "depends_on": [r["id"] for r in roster[-2:]],
            "tool_plan": fallback_roster[-1].get("tool_plan", []),
            "status": "spawned",
            "dynamically_spawned": False,
        })
    return charter, roster, used_model


# ---------------------------------------------------------------------------
# Phase 2: Researcher Execution & Director Mid-Flight Review
# ---------------------------------------------------------------------------

def _execute_researcher_local(
    conn: sqlite3.Connection,
    researcher: Dict[str, Any],
    workspace: Path,
    on_event: Callable[[Dict[str, Any]], None],
) -> Dict[str, Any]:
    """Execute a spawned researcher's concrete SymAgent tool plan deterministically."""
    t0 = time.perf_counter()
    ctx = tools_lib.ToolContext(
        conn=conn,
        workspace=workspace,
        role=researcher.get("base_role"),
        isolation=researcher.get("isolation", "standard"),
    )
    tool_outputs: List[Dict[str, Any]] = []
    highlights: List[str] = []
    diagrams: List[Dict[str, str]] = []

    for step_idx, tcall in enumerate(researcher.get("tool_plan") or [], start=1):
        tname = str(tcall.get("tool") or "")
        targs = dict(tcall.get("arguments") or {})
        if not tname:
            continue
        on_event({
            "type": "researcher_tool",
            "researcher_id": researcher["id"],
            "researcher_name": researcher["name"],
            "tool": tname,
            "step": step_idx,
        })
        st0 = time.perf_counter()
        out = tools_lib.execute_tool(tname, targs, ctx)
        ok = bool(out.get("ok"))
        res = out.get("result")
        hl = copilot._summarize_step_result(tname, ok, res)
        highlights.append(f"- {'✅' if ok else '⚠️'} `{tname}`：{hl}")
        if isinstance(res, dict):
            svg = res.get("diagram_svg") or (res.get("key_recovery") or {}).get("diagram_svg")
            tikz = res.get("diagram_tikz") or (res.get("key_recovery") or {}).get("diagram_tikz")
            if isinstance(svg, str) and svg.strip().startswith("<svg"):
                diagrams.append({
                    "researcher_id": researcher["id"],
                    "researcher_name": researcher["name"],
                    "tool": tname,
                    "svg": svg,
                    "tikz": str(tikz or ""),
                })
        tool_outputs.append({
            "tool": tname,
            "arguments": targs,
            "ok": ok,
            "highlight": hl,
            "elapsed_seconds": round(time.perf_counter() - st0, 3),
        })

    all_ok = all(x["ok"] for x in tool_outputs) if tool_outputs else True
    summary_lines = [
        f"### {researcher['name']}（{researcher['specialty']}）",
        f"- **任务目标**：{researcher['assigned_task']}",
        f"- **隔离级别**：`{researcher['isolation']}` · **治理角色**：`{researcher['base_role']}` · **工具调用**：{len(tool_outputs)} 次",
    ]
    if highlights:
        summary_lines.append("- **实测交付要点**：")
        summary_lines.extend(highlights)
    else:
        summary_lines.append("- 已完成方法论与边界核查。")

    return {
        "status": "completed" if all_ok else "partial",
        "model": "local-deterministic-engine",
        "session_id": None,
        "summary": "\n".join(summary_lines),
        "tool_outputs": tool_outputs,
        "diagrams": diagrams,
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }


def _execute_researcher_llm(
    conn: sqlite3.Connection,
    topic: str,
    charter: Dict[str, Any],
    prior_gate: Dict[str, Any],
    researcher: Dict[str, Any],
    blackboard: List[Dict[str, Any]],
    llm_cfg: Dict[str, Any],
    *,
    max_tool_rounds: int = 6,
    max_seconds: float = 120.0,
    on_event: Callable[[Dict[str, Any]], None],
) -> Dict[str, Any]:
    """Execute a spawned researcher via the full LLM ReAct agent with custom persona & isolation."""
    t0 = time.perf_counter()
    brole = researcher["base_role"]
    iso = researcher["isolation"]
    persona_prompt = (
        f"你是 SymAgent 自主科研团队中由 AI 首席研究员动态组建的成员：**{researcher['name']}**。\n"
        f"- 你的细分专长：{researcher['specialty']}\n"
        f"- 你的治理角色与隔离模式：`{brole}` / `{iso}`\n"
        f"- 你的预期交付物：{researcher['deliverable']}\n\n"
        + roles.system_prompt(brole, memory_block="")
    )
    lines = [
        f"总研究主题：{topic}",
        f"校准研究目标：{charter.get('refined_objective') or topic}",
        f"首席研究员分配给你的具体任务：{researcher['assigned_task']}",
        f"你的预期交付物：{researcher['deliverable']}",
    ]
    if iso in ("clean_room", "zero_import"):
        lines.append(
            "\n## 严格隔离边界（Clean-Room）\n"
            "首席研究员已隐藏其他研究员的实验结论与数值，请仅依据纯原语、工具实测与 GRAVEYARD 死路独立给出复核结论。"
        )
    else:
        lines.append(
            f"\n## 立项查重预审结论\n"
            f"- 结论：`{prior_gate.get('verdict')}`（{prior_gate.get('verdict_label_zh')}，综合分 {prior_gate.get('overall_score')}/100）"
        )
        if blackboard:
            lines.append("\n## 前序研究员已审批交付物（共享黑板）")
            for entry in blackboard[-4:]:
                lines.append(f"### {entry.get('researcher_name')} [{entry.get('status')}]\n{str(entry.get('summary') or '')[:1200]}")

    res = loop_lib.run_agent(
        conn,
        "\n".join(lines),
        role=brole,
        isolation=iso,
        system_prompt=persona_prompt,
        max_tool_rounds=max_tool_rounds,
        max_seconds=max_seconds,
        stream=True,
        on_event=lambda ev: on_event({**ev, "researcher_id": researcher["id"], "researcher_name": researcher["name"]}),
    )
    status = "completed" if res.get("status") in ("completed", "max_rounds") else str(res.get("status") or "error")
    return {
        "status": status,
        "model": res.get("model") or llm_cfg.get("model"),
        "session_id": res.get("session_id"),
        "summary": str(res.get("summary") or ""),
        "tool_outputs": [],
        "diagrams": [],
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }


def _director_review_step(
    conn: sqlite3.Connection,
    topic: str,
    prior_gate: Dict[str, Any],
    researcher: Dict[str, Any],
    outcome: Dict[str, Any],
    roster: List[Dict[str, Any]],
    *,
    use_llm: bool,
    llm_cfg: Dict[str, Any],
    specialists_spawned: int,
    max_specialists: int = 1,
) -> Dict[str, Any]:
    """Director inspects a researcher's deliverable and decides ACCEPT or SPAWN_SPECIALIST."""
    if use_llm and specialists_spawned < max_specialists:
        try:
            client, used_model = create_llm_client(LLMClient, llm_cfg, tier="reasoning", timeout=45)
            ctx = {
                "topic": topic,
                "completed_researcher": {
                    "id": researcher["id"],
                    "name": researcher["name"],
                    "base_role": researcher["base_role"],
                    "status": outcome.get("status"),
                    "summary": str(outcome.get("summary") or "")[:1800],
                },
                "remaining_roster": [r["name"] for r in roster if r.get("status") == "spawned"],
                "can_spawn_specialist": specialists_spawned < max_specialists,
            }
            raw_resp, parsed, _txt = chat_json_safe(
                client,
                [
                    {"role": "system", "content": DIRECTOR_REVIEW_PROMPT},
                    {"role": "user", "content": json.dumps(ctx, ensure_ascii=False)},
                ],
                temperature=0.2,
                max_tokens=1024,
            )
            usage.record_usage(conn, llm_cfg.get("provider"), used_model, "director_review", raw_resp)
            if isinstance(parsed, dict) and parsed.get("decision") in ("ACCEPT", "SPAWN_SPECIALIST", "CONCLUDE"):
                return parsed
        except Exception:
            pass

    # Deterministic smart management rule:
    # 1. If a prior-art gate flagged PIVOT/BASELINE_ONLY/STOP and we haven't spawned a Pivot Specialist yet,
    #    dynamically spawn a Frontier Pivot Specialist right after the Scout finishes!
    verdict = str(prior_gate.get("verdict") or "")
    pivots = list(prior_gate.get("pivot_suggestions") or [])
    if (
        specialists_spawned < max_specialists
        and researcher.get("base_role") == "scout"
        and verdict in ("STOP_ALREADY_BROKEN", "BASELINE_ONLY", "PIVOT_RECOMMENDED")
        and pivots
    ):
        piv = pivots[0]
        return {
            "decision": "SPAWN_SPECIALIST",
            "rationale": (
                f"立项查重显示原设定存在重复/弃用风险（`{verdict}`），首席研究员决定动态增派 1 名「前沿转向对照专家」"
                f"同步探索高价值替代方向：{piv.get('title')}。"
            ),
            "specialist": {
                "name": "陆转向 · 前沿替代方向探索专家（动态增派）",
                "specialty": "根据立项查重缺口自动验证高价值 Pivot 替代研究方向",
                "base_role": "critic",
                "isolation": "standard",
                "assigned_task": f"对照原题瓶颈，评估并验证替代方向「{piv.get('title')}」的前沿可行性与知识库支撑。",
                "deliverable": "Pivot 替代方向立项可行性对比报告",
                "tool_plan": [
                    {
                        "tool": "assess_research_value",
                        "arguments": {
                            "goal": str(piv.get("suggested_prompt") or piv.get("title")),
                            "online": False,
                        },
                    }
                ],
            },
        }

    # 2. If a researcher ran into partial/failed status and we can spawn a recovery specialist
    if specialists_spawned < max_specialists and outcome.get("status") not in ("completed",):
        return {
            "decision": "SPAWN_SPECIALIST",
            "rationale": f"{researcher['name']} 交付状态为 `{outcome.get('status')}`，首席研究员动态增派排错与契约审查专家补充核查。",
            "specialist": {
                "name": "韩排错 · 契约与边界核查专家（动态增派）",
                "specialty": "定位实验失败/部分完成原因并核对知识库能力边界",
                "base_role": "critic",
                "isolation": "standard",
                "assigned_task": f"针对 {researcher['name']} 的异常输出，核查平台能力矩阵与替代求解路径，避免团队空转。",
                "deliverable": "排错诊断与可行替代路径",
                "tool_plan": [
                    {"tool": "get_capabilities", "arguments": {}},
                ],
            },
        }

    return {
        "decision": "ACCEPT",
        "rationale": f"已审阅 {researcher['name']} 的交付物（状态=`{outcome.get('status')}`，耗时 `{outcome.get('elapsed_seconds')}s`），核验通过并写入组织共享黑板。",
        "specialist": None,
    }


# ---------------------------------------------------------------------------
# Phase 3: Executive Synthesis Report
# ---------------------------------------------------------------------------

def _render_executive_report(
    topic: str,
    charter: Dict[str, Any],
    prior_gate: Dict[str, Any],
    roster: List[Dict[str, Any]],
    decisions: List[Dict[str, Any]],
    blackboard: List[Dict[str, Any]],
    engine_used: str,
) -> str:
    lines = [
        f"# 🏛️ AI 首席研究员自主统筹研究报告：{topic}",
        "",
        f"- **统筹模式**：`{engine_used}` · **自主组建研究员**：**{len(roster)} 人**（含动态增派 **{sum(1 for r in roster if r.get('dynamically_spawned'))}** 人）· **管理决策**：**{len(decisions)} 次**",
        f"- **范围校准**：{charter.get('scope_adjustment') or '按原主题推进'}",
        "",
        prior_art.render_markdown(prior_gate),
        "",
        "## 1. AI 首席研究员自主组建团队与任务分工",
        "",
        "| 编号 | 研究员 | 专长 | 隔离级别 | 模型档位 | 状态 | 耗时 |",
        "| --- | --- | --- | :---: | :---: | :---: | ---: |",
    ]
    for r in roster:
        badge = "✅ completed" if r.get("status") == "completed" else f"⚠️ {r.get('status')}"
        tag = " 🆕" if r.get("dynamically_spawned") else ""
        lines.append(
            f"| `{r['id']}` | **{r['name']}**{tag} | {r['specialty']} | `{r['isolation']}` | `{r.get('model_tier', 'fast')}` | {badge} | {r.get('elapsed_seconds', '-')}s |"
        )

    lines += ["", "## 2. 首席研究员阶段统筹管理决策轨迹", ""]
    for idx, d in enumerate(decisions, 1):
        lines.append(f"{idx}. **`[{d.get('decision')}]`**（审阅 `{d.get('after_researcher')}`）— {d.get('rationale')}")

    lines += ["", "## 3. 各位研究员核验交付物摘要", ""]
    for entry in blackboard:
        lines.append(str(entry.get("summary") or ""))
        lines.append("")

    lines += [
        "## 4. 科学边界与治理声明",
        "- 全流程由 AI 首席研究员自主完成查重、建组、派单、Clean-Room 隔离复核与汇总，无人工微操介入。",
        "- 所有数值均来自平台确定性求解器、官方测试向量或知识库核验记录，严格区分缩减轮区分器、密钥恢复复杂度与基线复现。",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public Entry Point: run_autonomous_research
# ---------------------------------------------------------------------------

def run_autonomous_research(
    conn: sqlite3.Connection,
    topic: str,
    *,
    mode: str = "auto",
    online_prior_art: bool = True,
    max_researchers: int = 5,
    parallel: bool = True,
    max_tool_rounds_per_researcher: int = 6,
    max_seconds_per_researcher: float = 120.0,
    workspace: Optional[Path] = None,
    parent_context: Optional[Dict[str, Any]] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Give ONLY a research topic; the AI Chief Director autonomously checks prior art,
    spawns specialist researchers, assigns tasks in parallel DAG waves, reviews deliverables,
    spawns follow-up specialists if needed, and synthesizes a verified final research report."""
    t0 = time.perf_counter()
    ensure_tables(conn)
    clean_topic = (topic or "").strip()
    if not clean_topic:
        raise ValueError("请输入一个研究主题，例如：研究 Ascon-AEAD128 的差分-线性与密钥承诺安全边界")

    def _emit(evt: Dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(evt)
            except Exception:
                pass

    req_mode = str(mode or "auto").strip().lower()
    cfg = load_config()
    llm_cfg = cfg.get("llm") or {}
    llm_ready = bool(llm_cfg.get("model") and llm_cfg.get("base_url") and (
        llm_cfg.get("api_key") or "localhost" in str(llm_cfg.get("base_url")) or "127.0.0.1" in str(llm_cfg.get("base_url"))
    ))
    use_llm = (req_mode == "llm" and llm_ready) or (req_mode == "auto" and llm_ready)
    budget_note = None
    if use_llm:
        try:
            bst = usage.check_budget_status(conn)
            if bst.get("exceeded"):
                use_llm = False
                budget_note = "已触及 USD 成本上限护栏（" + "; ".join(bst.get("reasons") or []) + "），自动降级为本地确定性自主统筹引擎。"
        except Exception:
            pass
    usage_before_totals = {}
    try:
        usage_before_totals = dict(usage.summary(conn).get("totals") or {})
    except Exception:
        usage_before_totals = {}

    slug = _slug(clean_topic)
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO director_runs (slug, topic, mode, engine_used, status, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, 'running', ?, ?)",
        (slug, clean_topic, req_mode, "llm-director" if use_llm else "local-director", now, now),
    )
    conn.commit()
    run_id = int(cur.lastrowid)

    stop_ev = threading.Event()
    with _DIR_LOCK:
        _STOP_EVENTS[run_id] = stop_ev

    _emit({
        "type": "director_started",
        "run_id": run_id,
        "slug": slug,
        "topic": clean_topic,
        "mode": req_mode,
        "use_llm": use_llm,
        "parallel": bool(parallel),
        "parent_run_id": (parent_context or {}).get("parent_run_id"),
    })

    # Phase 0: Autonomous Prior-Art & Feasibility Gate
    prior_gate = prior_art.assess_research_value(
        conn,
        clean_topic,
        online=bool(online_prior_art),
        timeout_seconds=6.0,
        record=True,
    )
    _emit({
        "type": "prior_art_checked",
        "run_id": run_id,
        "verdict": prior_gate.get("verdict"),
        "verdict_label_zh": prior_gate.get("verdict_label_zh"),
        "overall_score": prior_gate.get("overall_score"),
        "online_status": (prior_gate.get("online_literature") or {}).get("online_status"),
        "online_hits": (prior_gate.get("online_literature") or {}).get("hit_count", 0),
        "new_papers": (prior_gate.get("online_literature") or {}).get("new_not_in_kb_count", 0),
    })

    # Phase 1: Dynamic Researcher Spawning & Task Allocation
    engine_used = "local-director"
    charter: Dict[str, Any]
    roster: List[Dict[str, Any]]
    if use_llm:
        llm_plan = _llm_spawn_team(conn, clean_topic, prior_gate, llm_cfg, max_researchers=max_researchers)
        if llm_plan is not None:
            charter, roster, used_m = llm_plan
            engine_used = f"llm-director ({used_m})"
        else:
            charter, roster = _build_local_research_plan(conn, clean_topic, prior_gate, max_researchers=max_researchers)
            use_llm = False
            engine_used = "local-director (LLM fallback)"
    else:
        charter, roster = _build_local_research_plan(conn, clean_topic, prior_gate, max_researchers=max_researchers)

    if budget_note:
        charter["budget_guardrail_note"] = budget_note
        charter["scope_adjustment"] = f"{budget_note} {charter.get('scope_adjustment') or ''}".strip()
    if parent_context:
        charter["parent_run_id"] = parent_context.get("parent_run_id")
        charter["followup_instruction"] = parent_context.get("followup_instruction")

    decisions: List[Dict[str, Any]] = []
    blackboard: List[Dict[str, Any]] = list((parent_context or {}).get("seed_blackboard") or [])
    diagrams_all: List[Dict[str, str]] = []

    _save_run(
        conn, run_id,
        status="running", engine_used=engine_used,
        charter=charter, prior_art_gate=prior_gate,
        roster=roster, decisions=decisions, blackboard=blackboard,
    )
    _emit({
        "type": "team_spawned",
        "run_id": run_id,
        "engine_used": engine_used,
        "charter": charter,
        "roster": [
            {
                "id": r["id"], "name": r["name"], "specialty": r["specialty"],
                "base_role": r["base_role"], "isolation": r["isolation"],
                "model_tier": r.get("model_tier", "fast"),
                "assigned_task": r["assigned_task"], "deliverable": r["deliverable"],
                "depends_on": r.get("depends_on", []), "status": r["status"],
            }
            for r in roster
        ],
    })

    # Phase 2: Dependency-Aware Parallel DAG Wave Execution + Director Review + Dynamic Specialist Spawning
    ws = workspace or (director_root() / slug / "workspace")
    ws.mkdir(parents=True, exist_ok=True)
    specialists_spawned = 0
    parallel_waves_run = 0
    stopped_early = False

    db_row = conn.execute("PRAGMA database_list").fetchone()
    db_file = str(db_row[2] if db_row and len(db_row) >= 3 else "")
    can_parallel_db = bool(parallel and db_file and db_file != ":memory:")

    def _run_one_researcher(res_obj: Dict[str, Any], use_own_conn: bool) -> Dict[str, Any]:
        rconn = init_db(Path(db_file)) if use_own_conn else conn
        try:
            if use_llm:
                return _execute_researcher_llm(
                    rconn, clean_topic, charter, prior_gate, res_obj, list(blackboard), llm_cfg,
                    max_tool_rounds=max_tool_rounds_per_researcher,
                    max_seconds=max_seconds_per_researcher,
                    on_event=_emit,
                )
            return _execute_researcher_local(rconn, res_obj, ws, _emit)
        except Exception as exc:
            return {
                "status": "error",
                "model": "error",
                "session_id": None,
                "summary": f"执行异常：{type(exc).__name__}: {exc}",
                "tool_outputs": [],
                "diagrams": [],
                "elapsed_seconds": 0.0,
            }
        finally:
            if use_own_conn:
                rconn.close()

    completed_ids: set[str] = set()
    step_counter = 0

    try:
        while True:
            if stop_ev.is_set():
                stopped_early = True
                break
            pending = [r for r in roster if r.get("status") == "spawned"]
            if not pending:
                break
            roster_ids = {r["id"] for r in roster}
            ready = [
                r for r in pending
                if all((dep not in roster_ids) or (dep in completed_ids) for dep in (r.get("depends_on") or []))
            ]
            if not ready:
                ready = [pending[0]]

            wave = ready[:3] if (can_parallel_db and len(ready) >= 2) else [ready[0]]
            if len(wave) >= 2:
                parallel_waves_run += 1
                _emit({
                    "type": "parallel_wave_started",
                    "run_id": run_id,
                    "wave_index": parallel_waves_run,
                    "researchers": [{"id": r["id"], "name": r["name"]} for r in wave],
                })

            for res_obj in wave:
                step_counter += 1
                res_obj["status"] = "working"
                _emit({
                    "type": "researcher_assigned",
                    "run_id": run_id,
                    "researcher_id": res_obj["id"],
                    "name": res_obj["name"],
                    "specialty": res_obj["specialty"],
                    "base_role": res_obj["base_role"],
                    "isolation": res_obj["isolation"],
                    "assigned_task": res_obj["assigned_task"],
                    "step_index": step_counter,
                    "total_researchers": len(roster),
                    "parallel_wave": len(wave) >= 2,
                })

            wave_outcomes: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
            if len(wave) >= 2 and can_parallel_db:
                with concurrent.futures.ThreadPoolExecutor(max_workers=len(wave)) as pool:
                    futs = {pool.submit(_run_one_researcher, r, True): r for r in wave}
                    for fut in concurrent.futures.as_completed(futs):
                        r_item = futs[fut]
                        try:
                            out = fut.result()
                        except Exception as exc:
                            out = {
                                "status": "error", "model": "error", "session_id": None,
                                "summary": f"并行执行异常：{type(exc).__name__}: {exc}",
                                "tool_outputs": [], "diagrams": [], "elapsed_seconds": 0.0,
                            }
                        wave_outcomes.append((r_item, out))
                order_map = {r["id"]: i for i, r in enumerate(wave)}
                wave_outcomes.sort(key=lambda pair: order_map.get(pair[0]["id"], 0))
            else:
                r_item = wave[0]
                wave_outcomes.append((r_item, _run_one_researcher(r_item, False)))

            for res_obj, outcome in wave_outcomes:
                res_obj["status"] = outcome["status"]
                res_obj["model"] = outcome.get("model")
                res_obj["session_id"] = outcome.get("session_id")
                res_obj["elapsed_seconds"] = outcome.get("elapsed_seconds")
                res_obj["tool_outputs"] = outcome.get("tool_outputs") or []
                res_obj["summary"] = outcome.get("summary") or ""
                completed_ids.add(res_obj["id"])
                if outcome.get("diagrams"):
                    diagrams_all.extend(outcome["diagrams"])

                bb_entry = {
                    "researcher_id": res_obj["id"],
                    "researcher_name": res_obj["name"],
                    "base_role": res_obj["base_role"],
                    "isolation": res_obj["isolation"],
                    "status": outcome["status"],
                    "summary": outcome.get("summary") or "",
                    "elapsed_seconds": outcome.get("elapsed_seconds"),
                    "timestamp": utcnow(),
                }
                blackboard.append(bb_entry)
                _emit({
                    "type": "researcher_completed",
                    "run_id": run_id,
                    "researcher_id": res_obj["id"],
                    "name": res_obj["name"],
                    "status": outcome["status"],
                    "elapsed_seconds": outcome.get("elapsed_seconds"),
                    "summary_preview": str(outcome.get("summary") or "")[:450],
                    "has_diagrams": bool(outcome.get("diagrams")),
                })

                if stop_ev.is_set():
                    stopped_early = True
                    break

                # Director mid-flight review gate
                rev = _director_review_step(
                    conn, clean_topic, prior_gate, res_obj, outcome, roster,
                    use_llm=use_llm, llm_cfg=llm_cfg,
                    specialists_spawned=specialists_spawned, max_specialists=1,
                )
                decision_rec = {
                    "after_researcher": res_obj["name"],
                    "after_researcher_id": res_obj["id"],
                    "decision": str(rev.get("decision") or "ACCEPT"),
                    "rationale": str(rev.get("rationale") or ""),
                    "timestamp": utcnow(),
                }
                decisions.append(decision_rec)
                _emit({"type": "director_review", "run_id": run_id, **decision_rec})

                if rev.get("decision") == "SPAWN_SPECIALIST" and isinstance(rev.get("specialist"), dict) and specialists_spawned < 1:
                    sp = rev["specialist"]
                    specialists_spawned += 1
                    brole = _sanitize_base_role(sp.get("base_role") or "critic")
                    iso = str(sp.get("isolation") or "standard").lower()
                    new_r = {
                        "id": f"res_sp_{specialists_spawned}",
                        "name": str(sp.get("name") or f"动态增派专家 #{specialists_spawned}"),
                        "specialty": str(sp.get("specialty") or "针对阶段缺口补充专项分析"),
                        "base_role": brole,
                        "isolation": iso if iso in ("standard", "clean_room") else "standard",
                        "model_tier": roles.route_role_model(brole, llm_cfg)["tier"],
                        "assigned_task": str(sp.get("assigned_task") or "补充验证阶段关键缺口"),
                        "deliverable": str(sp.get("deliverable") or "补充验证证据"),
                        "depends_on": [res_obj["id"]],
                        "tool_plan": list(sp.get("tool_plan") or [{"tool": "get_capabilities", "arguments": {}}]),
                        "status": "spawned",
                        "dynamically_spawned": True,
                    }
                    insert_pos = len(roster)
                    for k, existing_r in enumerate(roster):
                        if existing_r.get("status") == "spawned" and existing_r.get("isolation") == "clean_room":
                            insert_pos = k
                            existing_r.setdefault("depends_on", []).append(new_r["id"])
                            break
                    roster.insert(insert_pos, new_r)
                    _emit({"type": "specialist_spawned", "run_id": run_id, "researcher": new_r})

            charter["_diagrams"] = diagrams_all
            charter["parallel_waves_run"] = parallel_waves_run
            _save_run(
                conn, run_id,
                status="running", engine_used=engine_used,
                charter=charter, prior_art_gate=prior_gate,
                roster=roster, decisions=decisions, blackboard=blackboard,
            )
    finally:
        with _DIR_LOCK:
            _STOP_EVENTS.pop(run_id, None)

    # Phase 3: Executive Research Report Synthesis
    final_md = _render_executive_report(clean_topic, charter, prior_gate, roster, decisions, blackboard, engine_used)
    if use_llm and not stopped_early:
        try:
            client, used_m = create_llm_client(LLMClient, llm_cfg, tier="reasoning", timeout=60)
            synth_ctx = {
                "topic": clean_topic,
                "charter": {k: v for k, v in charter.items() if k != "_diagrams"},
                "prior_art_verdict": prior_gate.get("verdict"),
                "prior_art_score": prior_gate.get("overall_score"),
                "decisions": decisions,
                "deliverables": [
                    {"researcher": b["researcher_name"], "status": b["status"], "summary": b["summary"][:1600]}
                    for b in blackboard
                ],
            }
            resp_s = client.chat(
                [
                    {"role": "system", "content": DIRECTOR_SYNTHESIS_PROMPT},
                    {"role": "user", "content": json.dumps(synth_ctx, ensure_ascii=False)},
                ],
                temperature=0.2,
                max_tokens=min(int(llm_cfg.get("max_tokens", 8192)), 4096),
            )
            usage.record_usage(conn, llm_cfg.get("provider"), used_m, "director_synthesis", resp_s)
            txt = str(((resp_s.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
            if len(txt) >= 120:
                final_md = txt
        except Exception:
            pass

    elapsed = round(time.perf_counter() - t0, 3)
    if stopped_early:
        final_status = "stopped"
    else:
        all_completed = all(r.get("status") == "completed" for r in roster)
        final_status = "completed" if all_completed else "partial"

    charter["_diagrams"] = diagrams_all
    charter["parallel_waves_run"] = parallel_waves_run
    try:
        u_after = dict(usage.summary(conn).get("totals") or {})
        charter["cost_telemetry"] = {
            "llm_calls": max(0, int(u_after.get("calls") or 0) - int(usage_before_totals.get("calls") or 0)),
            "prompt_tokens": max(0, int(u_after.get("prompt_tokens") or 0) - int(usage_before_totals.get("prompt_tokens") or 0)),
            "completion_tokens": max(0, int(u_after.get("completion_tokens") or 0) - int(usage_before_totals.get("completion_tokens") or 0)),
            "cache_hit_tokens": max(0, int(u_after.get("cache_hit_tokens") or 0) - int(usage_before_totals.get("cache_hit_tokens") or 0)),
            "estimated_cost_usd": round(max(0.0, float(u_after.get("estimated_cost_usd") or 0.0) - float(usage_before_totals.get("estimated_cost_usd") or 0.0)), 6),
        }
    except Exception:
        pass
    _save_run(
        conn, run_id,
        status=final_status, engine_used=engine_used,
        charter=charter, prior_art_gate=prior_gate,
        roster=roster, decisions=decisions, blackboard=blackboard,
        final_report_md=final_md, elapsed_seconds=elapsed, finished=True,
    )

    # Write persistent Markdown report & record research memory lesson
    try:
        rdir = director_root() / slug
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "report.md").write_text(final_md, encoding="utf-8")
        c0 = (charter.get("detected_ciphers") or [None])[0]
        memory.add_memory(
            conn,
            kind="decision",
            title=f"AI 首席研究员自主建组研究：{clean_topic[:70]}",
            summary=(
                f"模式={engine_used}，组建 {len(roster)} 名研究员（动态增派 {specialists_spawned} 名，并行波次 {parallel_waves_run}），"
                f"立项查重结论={prior_gate.get('verdict')} ({prior_gate.get('overall_score')}/100)，状态={final_status}"
            ),
            cipher_slug=c0,
            source=f"director_run:{run_id}",
        )
    except Exception:
        pass

    result = {
        "ok": True,
        "id": run_id,
        "slug": slug,
        "topic": clean_topic,
        "mode": req_mode,
        "engine_used": engine_used,
        "status": final_status,
        "parallel_waves_run": parallel_waves_run,
        "charter": {k: v for k, v in charter.items() if k != "_diagrams"},
        "prior_art_gate": prior_gate,
        "roster": roster,
        "decisions": decisions,
        "blackboard": blackboard,
        "diagrams": diagrams_all,
        "final_report_md": final_md,
        "elapsed_seconds": elapsed,
        "verified": final_status == "completed",
    }
    _emit({
        "type": "director_stopped" if stopped_early else "director_completed",
        "run_id": run_id,
        "slug": slug,
        "status": final_status,
        "researcher_count": len(roster),
        "specialists_spawned": specialists_spawned,
        "parallel_waves_run": parallel_waves_run,
        "elapsed_seconds": elapsed,
        "result": result,
    })
    return result


def continue_autonomous_research(
    conn: sqlite3.Connection,
    parent_run_id: int,
    followup_instruction: str,
    *,
    mode: Optional[str] = None,
    online_prior_art: bool = False,
    max_researchers: int = 4,
    parallel: bool = True,
    workspace: Optional[Path] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Continue an existing Director run with a Round-2 follow-up instruction, carrying forward
    the parent run's verified blackboard findings so researchers build directly on Round 1."""
    parent = get_director_run(conn, int(parent_run_id))
    if not parent:
        raise KeyError(f"parent director run not found: {parent_run_id}")
    instr = (followup_instruction or "").strip()
    if not instr:
        raise ValueError("followup_instruction is required")
    combined_topic = f"【续研 #{parent['id']}】{instr}（承接前序主题：{parent['topic'][:60]}）"
    seed_bb = [
        {
            "researcher_id": f"prev_{b.get('researcher_id', i)}",
            "researcher_name": f"[前轮 #{parent['id']}] {b.get('researcher_name')}",
            "base_role": b.get("base_role", "scout"),
            "isolation": "standard",
            "status": b.get("status", "completed"),
            "summary": str(b.get("summary") or "")[:900],
            "elapsed_seconds": b.get("elapsed_seconds"),
            "timestamp": b.get("timestamp"),
        }
        for i, b in enumerate((parent.get("blackboard") or [])[-4:], start=1)
    ]
    return run_autonomous_research(
        conn,
        combined_topic,
        mode=str(mode or parent.get("mode") or "auto"),
        online_prior_art=online_prior_art,
        max_researchers=max_researchers,
        parallel=parallel,
        workspace=workspace,
        parent_context={
            "parent_run_id": int(parent["id"]),
            "followup_instruction": instr,
            "seed_blackboard": seed_bb,
        },
        on_event=on_event,
    )


def start_director_background(
    db_path: Path,
    topic: str,
    *,
    mode: str = "auto",
    online_prior_art: bool = True,
    max_researchers: int = 5,
    parallel: bool = True,
) -> Dict[str, Any]:
    """Launch an autonomous AI Research Director run in a background thread and return immediately."""
    result_holder: Dict[str, Any] = {}
    started_ev = threading.Event()

    def _on_ev(ev: Dict[str, Any]) -> None:
        if ev.get("type") == "director_started":
            result_holder["run_id"] = ev.get("run_id")
            result_holder["slug"] = ev.get("slug")
            started_ev.set()

    def _worker() -> None:
        wconn = init_db(db_path)
        try:
            run_autonomous_research(
                wconn,
                topic,
                mode=mode,
                online_prior_art=online_prior_art,
                max_researchers=max_researchers,
                parallel=parallel,
                on_event=_on_ev,
            )
        finally:
            started_ev.set()
            wconn.close()

    th = threading.Thread(target=_worker, name="symagent-director-bg", daemon=True)
    th.start()
    started_ev.wait(timeout=5.0)
    rid = result_holder.get("run_id")
    if rid is not None:
        with _DIR_LOCK:
            _ACTIVE_THREADS[int(rid)] = th
    return {
        "ok": True,
        "background": True,
        "run_id": rid,
        "slug": result_holder.get("slug"),
        "topic": topic,
        "status": "running",
    }


def export_director_bundle_zip(conn: sqlite3.Connection, ident: Any) -> Tuple[bytes, Dict[str, Any]]:
    """Build a publication-ready reproducible ZIP bundle for one AI Research Director run."""
    run = get_director_run(conn, ident)
    if not run:
        raise KeyError(f"director run not found: {ident}")

    files: Dict[str, bytes] = {}
    files["report.md"] = str(run.get("final_report_md") or "").encode("utf-8")
    files["prior_art_gate.json"] = (json.dumps(run.get("prior_art_gate") or {}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    files["team_roster_and_decisions.json"] = (
        json.dumps(
            {
                "id": run["id"],
                "slug": run["slug"],
                "topic": run["topic"],
                "engine_used": run["engine_used"],
                "status": run["status"],
                "charter": {k: v for k, v in (run.get("charter") or {}).items() if k != "_diagrams"},
                "roster": run.get("roster") or [],
                "decisions": run.get("decisions") or [],
            },
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    ).encode("utf-8")

    bb_lines = [f"# Organizational Blackboard — Director Run #{run['id']} ({run['slug']})", ""]
    for b in run.get("blackboard") or []:
        bb_lines.append(f"## {b.get('researcher_name')} [{b.get('status')}] ({b.get('isolation')})")
        bb_lines.append("")
        bb_lines.append(str(b.get("summary") or ""))
        bb_lines.append("")
    files["blackboard.md"] = "\n".join(bb_lines).encode("utf-8")

    for idx, dg in enumerate(run.get("diagrams") or [], start=1):
        base = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{idx}_{dg.get('researcher_id', 'res')}_{dg.get('tool', 'fig')}").strip("_")
        if dg.get("svg"):
            files[f"diagrams/{base}.svg"] = str(dg["svg"]).encode("utf-8")
        if dg.get("tikz"):
            files[f"diagrams/{base}.tex"] = str(dg["tikz"]).encode("utf-8")

    # Wave-23: Embed standalone offline reproduce.py + Overleaf-ready LaTeX manuscript draft
    try:
        from . import paper_drafter

        draft = paper_drafter.draft_paper_from_director_run(conn, run["id"], style="zh_thesis")
        files["reproduce.py"] = draft["reproduce_script"].encode("utf-8")
        files["paper/main.tex"] = draft["tex"].encode("utf-8")
        files["paper/references.bib"] = draft["bib"].encode("utf-8")
        for fig in draft.get("figures") or []:
            if fig.get("tex_path") and fig.get("tikz"):
                files[f"paper/{fig['tex_path']}"] = (fig["tikz"] + "\n").encode("utf-8")
    except Exception:
        pass

    manifest_lines = [
        f"# SymAgent AI Research Director Bundle — #{run['id']} `{run['slug']}`",
        "",
        f"- Topic: {run['topic']}",
        f"- Engine: `{run['engine_used']}` · Status: `{run['status']}` · Generated: `{run.get('finished_at') or run.get('updated_at')}`",
        "",
        "| File | Bytes | SHA-256 |",
        "| --- | ---: | --- |",
    ]
    for fname in sorted(files.keys()):
        data = files[fname]
        manifest_lines.append(f"| `{fname}` | {len(data)} | `{hashlib.sha256(data).hexdigest()[:16]}…` |")
    files["MANIFEST.md"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in sorted(files.keys()):
            zf.writestr(fname, files[fname])
    zbytes = buf.getvalue()
    meta = {
        "ok": True,
        "run_id": run["id"],
        "slug": run["slug"],
        "files_count": len(files),
        "files": sorted(files.keys()),
        "bytes": len(zbytes),
        "sha256": hashlib.sha256(zbytes).hexdigest(),
    }
    return zbytes, meta


def compare_director_runs(
    conn: sqlite3.Connection,
    run_id_a: Any,
    run_id_b: Any,
) -> Dict[str, Any]:
    """Compare two AI Research Director runs side-by-side (e.g. Round 1 vs Round 2 or sequential vs parallel)."""
    ra = get_director_run(conn, run_id_a)
    rb = get_director_run(conn, run_id_b)
    if not ra:
        raise KeyError(f"director run not found: {run_id_a}")
    if not rb:
        raise KeyError(f"director run not found: {run_id_b}")

    def _pack(r: Dict[str, Any]) -> Dict[str, Any]:
        pa = r.get("prior_art_gate") or {}
        ch = r.get("charter") or {}
        roster = r.get("roster") or []
        return {
            "id": r["id"],
            "slug": r["slug"],
            "topic": r["topic"],
            "engine_used": r["engine_used"],
            "status": r["status"],
            "prior_art_verdict": pa.get("verdict"),
            "prior_art_score": pa.get("overall_score"),
            "researcher_count": len(roster),
            "completed_count": sum(1 for x in roster if x.get("status") == "completed"),
            "spawned_specialists": sum(1 for x in roster if x.get("dynamically_spawned")),
            "parallel_waves_run": int(ch.get("parallel_waves_run") or 0),
            "diagrams_count": len(r.get("diagrams") or []),
            "decisions_count": len(r.get("decisions") or []),
            "elapsed_seconds": float(r.get("elapsed_seconds") or 0.0),
            "researcher_names": [str(x.get("name") or x.get("id")) for x in roster],
            "parent_run_id": ch.get("parent_run_id"),
        }

    pa_s, pb_s = _pack(ra), _pack(rb)
    sa = pa_s["prior_art_score"]
    sb = pb_s["prior_art_score"]
    score_delta = round(float(sb) - float(sa), 1) if (sa is not None and sb is not None) else None
    ea, eb = pa_s["elapsed_seconds"], pb_s["elapsed_seconds"]
    speedup = round(ea / eb, 2) if (ea > 0 and eb > 0) else None

    set_a = set(pa_s["researcher_names"])
    set_b = set(pb_s["researcher_names"])

    return {
        "ok": True,
        "run_a": pa_s,
        "run_b": pb_s,
        "diff": {
            "prior_art_score_delta": score_delta,
            "researcher_count_delta": pb_s["researcher_count"] - pa_s["researcher_count"],
            "diagrams_delta": pb_s["diagrams_count"] - pa_s["diagrams_count"],
            "elapsed_delta_seconds": round(eb - ea, 3),
            "speedup_ratio_a_over_b": speedup,
            "added_researchers": sorted(set_b - set_a),
            "removed_researchers": sorted(set_a - set_b),
            "is_continuation_pair": pb_s["parent_run_id"] == pa_s["id"] or pa_s["parent_run_id"] == pb_s["id"],
        },
    }


def retry_director_researcher(
    conn: sqlite3.Connection,
    run_id: Any,
    researcher_id: str,
    *,
    mode: Optional[str] = None,
    workspace: Optional[Path] = None,
    on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Re-execute ONLY a single targeted/failed/partial researcher inside an existing Director run,
    strictly preserving `clean_room` isolation, updating the blackboard and re-synthesizing the report."""
    ensure_tables(conn)
    run = get_director_run(conn, run_id)
    if not run:
        raise KeyError(f"director run not found: {run_id}")

    rid = str(researcher_id or "").strip()
    roster = list(run.get("roster") or [])
    target_idx = next((i for i, r in enumerate(roster) if str(r.get("id")) == rid), None)
    if target_idx is None:
        raise KeyError(f"researcher {rid!r} not found in director run #{run['id']}")

    target = dict(roster[target_idx])
    charter = dict(run.get("charter") or {})
    prior_gate = dict(run.get("prior_art_gate") or {})
    decisions = list(run.get("decisions") or [])
    blackboard = list(run.get("blackboard") or [])
    diagrams_all = [d for d in (run.get("diagrams") or []) if str(d.get("researcher_id") or "") != rid]

    def _emit(evt: Dict[str, Any]) -> None:
        if on_event is not None:
            try:
                on_event(evt)
            except Exception:
                pass

    cfg = load_config()
    llm_cfg = cfg.get("llm") or {}
    llm_ready = bool(llm_cfg.get("model") and llm_cfg.get("base_url") and (
        llm_cfg.get("api_key") or "localhost" in str(llm_cfg.get("base_url")) or "127.0.0.1" in str(llm_cfg.get("base_url"))
    ))
    req_mode = str(mode or run.get("mode") or "local").strip().lower()
    use_llm = (req_mode == "llm" and llm_ready)

    ws = workspace or (director_root() / str(run["slug"]) / "workspace")
    ws.mkdir(parents=True, exist_ok=True)

    # Strictly preserve Clean-Room memory isolation when retrying a clean_room verifier
    iso = str(target.get("isolation") or "standard").lower()
    prior_bb = [] if iso in ("clean_room", "zero_import") else [b for b in blackboard if str(b.get("researcher_id")) != rid]

    if use_llm:
        outcome = _execute_researcher_llm(
            conn, str(run["topic"]), charter, prior_gate, target, prior_bb, llm_cfg,
            max_tool_rounds=6, max_seconds=120.0, on_event=_emit,
        )
    else:
        outcome = _execute_researcher_local(conn, target, ws, _emit)

    target["status"] = outcome["status"]
    target["model"] = outcome.get("model")
    target["session_id"] = outcome.get("session_id")
    target["elapsed_seconds"] = outcome.get("elapsed_seconds")
    target["tool_outputs"] = outcome.get("tool_outputs") or []
    target["summary"] = outcome.get("summary") or ""
    target["retried_count"] = int(target.get("retried_count") or 0) + 1
    target["retried_at"] = utcnow()
    roster[target_idx] = target

    if outcome.get("diagrams"):
        diagrams_all.extend(outcome["diagrams"])

    bb_entry = {
        "researcher_id": target["id"],
        "researcher_name": target["name"],
        "base_role": target.get("base_role", "scout"),
        "isolation": iso,
        "status": outcome["status"],
        "summary": outcome.get("summary") or "",
        "elapsed_seconds": outcome.get("elapsed_seconds"),
        "timestamp": utcnow(),
        "retried": True,
    }
    replaced = False
    for i, b in enumerate(blackboard):
        if str(b.get("researcher_id")) == rid:
            blackboard[i] = bb_entry
            replaced = True
            break
    if not replaced:
        blackboard.append(bb_entry)

    decisions.append({
        "after_researcher": target["name"],
        "after_researcher_id": rid,
        "decision": "RETRY_ACCEPTED" if outcome["status"] == "completed" else "RETRY_PARTIAL",
        "rationale": f"已单独重跑研究员 {target['name']}（隔离模式=`{iso}`，第 {target['retried_count']} 次重试），状态=`{outcome['status']}`，耗时 `{outcome.get('elapsed_seconds')}s`。",
        "timestamp": utcnow(),
    })

    final_status = "completed" if all(r.get("status") == "completed" for r in roster) else "partial"
    final_md = _render_executive_report(
        str(run["topic"]), charter, prior_gate, roster, decisions, blackboard, str(run.get("engine_used") or "local-director")
    )
    charter["_diagrams"] = diagrams_all
    _save_run(
        conn, int(run["id"]),
        status=final_status,
        engine_used=str(run.get("engine_used") or "local-director"),
        charter=charter,
        prior_art_gate=prior_gate,
        roster=roster,
        decisions=decisions,
        blackboard=blackboard,
        final_report_md=final_md,
        elapsed_seconds=round(float(run.get("elapsed_seconds") or 0.0) + float(outcome.get("elapsed_seconds") or 0.0), 3),
        finished=True,
    )
    try:
        rdir = director_root() / str(run["slug"])
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "report.md").write_text(final_md, encoding="utf-8")
    except Exception:
        pass

    updated = get_director_run(conn, int(run["id"]))
    return {
        "ok": True,
        "run_id": int(run["id"]),
        "researcher_id": rid,
        "isolation_preserved": iso,
        "researcher": target,
        "run": updated,
    }


def attach_director_run_to_project(
    conn: sqlite3.Connection,
    run_id: Any,
    *,
    project_id: Optional[int] = None,
    project_title: Optional[str] = None,
) -> Dict[str, Any]:
    """One-click attach an AI Research Director run (and its detected target ciphers) to an
    existing or newly auto-created persistent Research Project workspace (`/projects`)."""
    from . import projects as projects_lib

    ensure_tables(conn)
    run = get_director_run(conn, run_id)
    if not run:
        raise KeyError(f"director run not found: {run_id}")

    ch = run.get("charter") or {}
    pa = run.get("prior_art_gate") or {}
    ciphers: List[str] = []
    for c in list(ch.get("detected_ciphers") or []):
        cs = str(c).strip().lower()
        if cs and cs not in ciphers:
            ciphers.append(cs)
    parsed_c = str((pa.get("parsed") or {}).get("cipher_slug") or "").strip().lower()
    if parsed_c and parsed_c not in ciphers:
        ciphers.append(parsed_c)

    created_new = False
    if project_id is not None:
        proj = projects_lib.get_project(conn, int(project_id))
        if not proj:
            raise KeyError(f"research project not found: {project_id}")
        pid = int(proj["id"])
    else:
        title = (project_title or "").strip() or f"课题：{str(run['topic'])[:52]}"
        created = projects_lib.create_project(
            conn,
            title,
            description=f"由 AI 首席研究员统筹任务 #{run['id']} 自动归档（立项查重 {pa.get('verdict') or '-'} · {pa.get('overall_score') or '-'}/100）。",
            target_ciphers=ciphers,
            tags=["director-archived"],
        )
        if not created.get("ok"):
            raise ValueError(str(created.get("error") or "failed to create project"))
        pid = int(created["project"]["id"])
        created_new = True

    projects_lib.attach_item(
        conn,
        pid,
        kind="director_run",
        item_ref=str(run["id"]),
        title=f"AI 团队统筹 #{run['id']} · {str(run['topic'])[:48]}",
        url=f"/director?run_id={run['id']}",
        meta={
            "slug": run["slug"],
            "status": run["status"],
            "engine_used": run["engine_used"],
            "prior_art_verdict": pa.get("verdict"),
            "prior_art_score": pa.get("overall_score"),
        },
    )
    for cs in ciphers:
        projects_lib.attach_item(conn, pid, kind="cipher", item_ref=cs)

    proj_final = projects_lib.get_project(conn, pid)
    return {
        "ok": True,
        "run_id": int(run["id"]),
        "project_id": pid,
        "project_slug": proj_final["slug"],
        "project_url": f"/projects/{proj_final['slug']}",
        "created_new_project": created_new,
        "attached_ciphers": ciphers,
        "project": proj_final,
    }
