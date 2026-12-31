"""LLM + KB research campaigns.

A campaign is a small, persistent research agenda:
- the LLM reads the local KB, recent experiments and a user goal;
- it proposes 2-4 concrete steps with structured platform specs;
- the platform executes steps and feeds results + novelty scans back to the LLM;
- the LLM decides whether to continue, stop, or add one bounded next step.

This is deliberately not "LLM directly edits src/": every step is a plan or a
workspace model executed through the existing plan/evidence pipeline.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from . import capabilities, contracts, evidence, kb, memory, novelty, plans, prior_art, review, usage
from .agent.llm import LLMClient, LLMError, chat_json_safe, create_llm_client
from .ciphers import supported
from .config import KB_DIR, load_config
from .db import init_db, query
from .research import context as context_lib
from .research import pipeline

STORE = KB_DIR / "exploration" / "campaigns.yaml"

CAMPAIGN_PROMPT = """你是 SymAgent 的研究主任（research director）。
你只输出 JSON，不输出 Markdown。你要把一个研究目标拆成 2-4 个可被平台执行的步骤。

硬约束：
- 先读 context.prior_art_gate（系统自动完成的本地 KB + 在线学术文献查重与科研价值预审）：若 verdict 为 `STOP_ALREADY_BROKEN` / `BASELINE_ONLY` / `PIVOT_RECOMMENDED`，必须如实说明原因，并优先采纳 `pivot_suggestions` 或明确标注“仅作基线复现”，绝不盲目重复已被公开文献充分覆盖的设定。
- 先读 context.knowledge_pack：它包含算法档案、已验证基准、缺口雷达、近期实验、研究记忆、文献/标准/模板与声明契约。不要把未核验记录当作事实。
- 只能使用 context.capabilities 中 status=implemented/implemented-heuristic 的 cipher+method+engine 组合；不要假设未列出的模型已经实现。
- 不得声称“首次/新颖”；novelty 只能写“需查文献确认”。
- 不要重复 context.research_memory 中已经失败/超时/覆盖的配置，除非明确给出不同参数与理由。
- 只能用平台已实现的能力：
  research: {type, cipher(present/gift/simon/sm4/speck), method(differential/linear), max_rounds(1..12), engine(auto/sat/cpsat/smt/milp/arx-dp-beam), timeout}
  hull: {type, cipher(present/gift/simon/sm4), rounds(1..8), max_trails(1..50), timeout}
  linear_hull: {type, cipher(present/gift), rounds(1..8), max_trails(1..50), timeout}
  sample: {type, cipher:gift, rounds(1..12), input_diff, output_diff, samples}
  needs_model: {type:needs_model, model_to_build:"..."}
- 每一步必须有为什么做、成功标准、停止条件。
- 不要重复 recent_experiments 中已经完成且没有新参数的实验。
- 如果只是基线/复现，明确写 “baseline”，不要包装成新结果。
- 优先选择能产生可复核数值的研究问题；不确定时先给 needs_model 的最小 pilot。
- 最多 4 步，步骤要能在单机几分钟到几十分钟内完成。

JSON:
{
  "brief": "一句话研究问题",
  "known": ["本地 KB 中已知的 1-3 条事实"],
  "gap": "当前真正缺的是什么",
  "steps": [
    {
      "title": "...",
      "why": "...",
      "kind": "research|hull|linear_hull|sample|needs_model",
      "spec": {"type": "..."},
      "success_criteria": "...",
      "stop_condition": "..."
    }
  ],
  "risks": ["..."]
}"""

OBSERVER_PROMPT = """你是 SymAgent 的 Observer（只读观察员）。
你不能执行实验、不能创建计划、不能修改代码。你只分析当前 campaign 的状态。

请输出 JSON：
{
  "state": "一句话状态",
  "known": ["已经有哪些可靠结果"],
  "gaps": ["当前缺什么证据/参数/文献"],
  "evidence_quality": "strong|mixed|weak",
  "budget_risk": "low|medium|high",
  "recommended_next": "下一步建议（只描述，不执行）",
  "should_stop": false,
  "needs_human": false
}
约束：partial/timeout 不算成功；novelty risk 不是新颖性证明；不能编造结果。"""


BRANCH_PROMPT = """你是 SymAgent 的研究主任。现在需要为一个 campaign 提出若干**并行候选分支**，用于 best-of-N 探索。

要求：
- 只输出 JSON；
- 每个分支必须是一个平台可执行的 plan spec；
- 分支之间要在参数/端点/方法上有实质区别；
- 分支必须有为什么、成功标准、停止条件；
- 不得声称新颖；
- 最多 4 个分支。

JSON:
{
  "branches": [
    {
      "title": "...",
      "why": "...",
      "kind": "research|hull|linear_hull|sample|needs_model",
      "spec": {"type": "..."},
      "success_criteria": "...",
      "stop_condition": "...",
      "expected_cost": "low|medium|high"
    }
  ]
}"""


REFLECT_PROMPT = """你是 SymAgent 的研究主任。根据刚执行的计划和结果，判断下一步。
只输出 JSON：
{
  "assessment": "结果说明什么、不能说明什么",
  "novelty": "与已有文献/基准相比的风险，不得声称新颖",
  "decision": "continue|stop|needs_human",
  "next_step": null 或 {
    "title": "...",
    "why": "...",
    "kind": "research|hull|linear_hull|sample|needs_model",
    "spec": {"type": "..."},
    "success_criteria": "...",
    "stop_condition": "..."
  }
}
如果 claim_contract.verdict=fail，必须把它写成“证据不足/需补检查”，不能写成功。
如果结果失败，优先判断是模型问题、参数问题还是文献已覆盖；不要为了继续而继续。"""


def _slug(text: str) -> str:
    value = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", text.lower()).strip("-")
    return value[:60] or "campaign"


def _load() -> List[Dict[str, Any]]:
    if not STORE.exists():
        return []
    data = yaml.safe_load(STORE.read_text(encoding="utf-8")) or {}
    return data.get("campaigns", [])


def _save(items: List[Dict[str, Any]]) -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(
        yaml.safe_dump({"campaigns": items}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


def list_campaigns() -> List[Dict[str, Any]]:
    return _load()


def get_campaign(ident: str) -> Optional[Dict[str, Any]]:
    for item in _load():
        if str(item.get("id")) == str(ident) or item.get("slug") == ident:
            return item
    return None


def _campaign_plans(conn: sqlite3.Connection, campaign: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = query(
        conn,
        "SELECT * FROM plans WHERE hypothesis_key=? ORDER BY id",
        (campaign["slug"],),
    )
    out = []
    for row in rows:
        item = dict(row)
        item["spec"] = json.loads(item.get("spec_json") or "{}")
        out.append(item)
    return out


def _parent_map(campaign: Dict[str, Any]) -> Dict[int, int]:
    """Infer parent links from explicit fields and reflection history."""
    parents: Dict[int, int] = {}
    for step in campaign.get("steps", []):
        try:
            plan_id = int(step.get("plan_id"))
        except (TypeError, ValueError):
            continue
        parent = step.get("parent_plan_id")
        if parent is not None:
            parents[plan_id] = int(parent)
    for entry in campaign.get("history", []):
        child = (entry.get("reflection") or {}).get("created_plan_id")
        if child is None:
            continue
        try:
            parents[int(child)] = int(entry.get("plan_id"))
        except (TypeError, ValueError):
            continue
    return parents


def _node_score(status: str) -> Optional[float]:
    if status in ("done", "completed"):
        return 1.0
    if status == "partial":
        return 0.4
    if status in ("failed", "rejected", "skipped", "superseded", "blocked"):
        return 0.0
    return None


def build_tree(campaign: Dict[str, Any],
               plan_map: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
    """Build a persistent campaign tree from steps, plans and reflection links."""
    parents = _parent_map(campaign)
    nodes: Dict[int, Dict[str, Any]] = {}
    for step in campaign.get("steps", []):
        try:
            plan_id = int(step.get("plan_id"))
        except (TypeError, ValueError):
            continue
        plan = plan_map.get(plan_id) or {}
        status = str(plan.get("status") or step.get("status") or "unknown")
        nodes[plan_id] = {
            "plan_id": plan_id,
            "title": plan.get("title") or step.get("title"),
            "kind": plan.get("kind") or step.get("kind"),
            "status": status,
            "role": step.get("role") or ("branch" if step.get("branch_group") else "step"),
            "branch_group": step.get("branch_group"),
            "branch_index": step.get("branch_index"),
            "experiment_id": plan.get("experiment_id"),
            "why": step.get("why"),
            "score": _node_score(status),
            "parent_id": None,
            "depth": 0,
            "children": [],
        }

    roots: List[Dict[str, Any]] = []
    for plan_id, node in nodes.items():
        parent = parents.get(plan_id)
        if parent is not None and parent in nodes and parent != plan_id:
            node["parent_id"] = parent
            nodes[parent]["children"].append(node)
        else:
            roots.append(node)

    def sort_nodes(items: List[Dict[str, Any]]) -> None:
        items.sort(key=lambda n: (n.get("branch_index") or 0, n["plan_id"]))
        for item in items:
            sort_nodes(item["children"])

    def set_depth(node: Dict[str, Any], depth: int) -> None:
        node["depth"] = depth
        for child in node["children"]:
            set_depth(child, depth + 1)

    sort_nodes(roots)
    for root in roots:
        set_depth(root, 0)

    leaves = [
        node for node in nodes.values()
        if not node["children"] and node["score"] is not None
    ]
    best = max(leaves, key=lambda n: (n["score"], n["plan_id"])) if leaves else None
    status_counts: Dict[str, int] = {}
    for node in nodes.values():
        status_counts[node["status"]] = status_counts.get(node["status"], 0) + 1
    return {
        "roots": roots,
        "nodes": sorted(nodes.values(), key=lambda n: n["plan_id"]),
        "summary": {
            "nodes": len(nodes),
            "max_depth": max((n["depth"] for n in nodes.values()), default=0),
            "status_counts": status_counts,
            "best_leaf": {
                "plan_id": best["plan_id"],
                "title": best["title"],
                "score": best["score"],
            } if best else None,
        },
    }


def tree(conn: sqlite3.Connection, ident: str) -> Dict[str, Any]:
    current = get_campaign(ident)
    if not current:
        return {"ok": False, "error": f"campaign not found: {ident}"}
    plan_rows = _campaign_plans(conn, current)
    plan_map = {int(p["id"]): p for p in plan_rows}
    return {"ok": True, "campaign": current, **build_tree(current, plan_map)}


def tree_text(result: Dict[str, Any]) -> str:
    if not result.get("ok"):
        return result.get("error", "campaign tree error")
    campaign = result["campaign"]
    lines = [
        f"{campaign['slug']} [{campaign.get('status', '-')}]",
        f"nodes={result['summary']['nodes']}  depth={result['summary']['max_depth']}  "
        f"best={ (result['summary'].get('best_leaf') or {}).get('plan_id', '-') }",
    ]

    def walk(nodes: List[Dict[str, Any]], prefix: str) -> None:
        for index, node in enumerate(nodes):
            last = index == len(nodes) - 1
            connector = "└─" if last else "├─"
            score = "" if node["score"] is None else f" score={node['score']:.1f}"
            lines.append(
                f"{prefix}{connector} #{node['plan_id']} [{node['status']}] "
                f"{node['title']}{score}"
            )
            child_prefix = prefix + ("   " if last else "│  ")
            walk(node["children"], child_prefix)

    walk(result["roots"], "")
    return "\n".join(lines)


def _context(conn: sqlite3.Connection, goal: str, *, online_prior_art: bool = True) -> Dict[str, Any]:
    prior_gate: Optional[Dict[str, Any]] = None
    try:
        prior_gate = prior_art.assess_research_value(
            conn, goal, online=online_prior_art, timeout_seconds=6.0, record=True
        )
    except Exception:
        prior_gate = None
    papers = kb.search(conn, goal, limit=8)
    recent = pipeline.list_experiments(conn, 8)
    summary = pipeline.experiment_summary(conn)
    attack_rows = query(
        conn,
        "SELECT cipher_slug,attack_type,MAX(COALESCE(distinguisher_rounds,rounds_broken)) AS rounds "
        "FROM attacks WHERE verified=1 GROUP BY cipher_slug,attack_type "
        "ORDER BY cipher_slug,attack_type LIMIT 40",
    )
    terms = [w for w in re.findall(r"[A-Za-z0-9]{3,}", goal)][:6]
    paper_rows = []
    if terms:
        where = " OR ".join("(title LIKE ? OR abstract LIKE ?)" for _ in terms)
        params = []
        for term in terms:
            params.extend([f"%{term}%", f"%{term}%"])
        paper_rows = query(
            conn,
            f"SELECT title,abstract,year,venue,url FROM papers WHERE {where} "
            f"ORDER BY year DESC LIMIT 6",
            params,
        )
    knowledge_pack = ""
    try:
        pack = context_lib.build(conn, goal=goal, budget_chars=10000)
        knowledge_pack = str(pack.get("markdown") or "")
    except Exception:
        knowledge_pack = ""
    return {
        "goal": goal,
        "prior_art_gate": {
            "verdict": prior_gate.get("verdict"),
            "verdict_label_zh": prior_gate.get("verdict_label_zh"),
            "overall_score": prior_gate.get("overall_score"),
            "scores": prior_gate.get("scores"),
            "summary_reasons": prior_gate.get("summary_reasons"),
            "warnings": prior_gate.get("warnings"),
            "pivot_suggestions": prior_gate.get("pivot_suggestions"),
            "online_status": (prior_gate.get("online_literature") or {}).get("online_status"),
            "online_hits": [
                {"title": h.get("title"), "year": h.get("year"), "claimed_rounds": h.get("claimed_rounds"), "url": h.get("url")}
                for h in ((prior_gate.get("online_literature") or {}).get("hits") or [])[:5]
            ],
        } if prior_gate else None,
        "supported_ciphers": sorted(supported()),
        "capabilities": capabilities.matrix(),
        "capability_plan_types": capabilities.supported_plan_types(),
        "knowledge_pack": knowledge_pack,
        "research_memory": memory.list_memory(conn, limit=10),
        "paper_abstracts": [
            {"title": r["title"], "year": r["year"], "venue": r["venue"],
             "url": r["url"], "abstract": (r["abstract"] or "")[:1200]}
            for r in paper_rows
        ],
        "kb_search": {
            key: [
                {"slug": r.get("slug"), "title": r.get("title") or r.get("name"),
                 "snippet": (r.get("snippet") or "")[:300]}
                for r in rows[:4]
            ]
            for key, rows in papers.items()
        },
        "recent_experiments": [
            {
                "slug": e.get("slug"),
                "cipher": e.get("cipher_slug"),
                "method": e.get("method"),
                "status": e.get("status"),
                "best": {
                    "rounds": (e.get("best_result") or {}).get("rounds"),
                    "probability_log2": (e.get("best_result") or {}).get("probability_log2"),
                    "gap_log2": (e.get("best_result") or {}).get("gap_log2"),
                },
            }
            for e in recent
        ],
        "experiment_summary": summary[:12],
        "verified_attack_summary": [dict(r) for r in attack_rows],
    }


def _validate_step(step: Dict[str, Any]) -> Dict[str, Any]:
    spec = dict(step.get("spec") or {})
    if not spec:
        raise ValueError("step.spec is required")
    if spec.get("type") == "needs_model" or step.get("kind") == "needs_model":
        spec = {"type": "needs_model",
                "model_to_build": spec.get("model_to_build") or step.get("model_to_build") or ""}
        if not str(spec["model_to_build"]).strip():
            raise ValueError("needs_model requires model_to_build")
    else:
        spec = plans.validate_plan_spec(spec)
    if spec.get("type") == "linear_hull" and spec.get("cipher") not in ("present", "gift"):
        raise ValueError("linear_hull only supports present/gift")
    if "timeout" in spec:
        spec["timeout"] = min(float(spec["timeout"]), 120.0)
    return spec


def start(conn: sqlite3.Connection, title: str, goal: str, steps: int = 3,
          timeout: float = 180.0, budget_tokens: int = 12000,
          online_prior_art: bool = True) -> Dict[str, Any]:
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured"}
    context = _context(conn, goal, online_prior_art=online_prior_art)
    client, used_model = create_llm_client(LLMClient, llm, tier="reasoning", timeout=int(timeout))
    try:
        data, brief, text = chat_json_safe(
            client,
            [{"role": "system", "content": CAMPAIGN_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.2,
            max_tokens=min(int(llm.get("max_tokens", 8192)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}
    usage.record_usage(conn, llm.get("provider"), used_model, "campaign_plan", data)
    if not isinstance(brief, dict):
        return {"ok": False, "error": "LLM returned non-JSON", "raw": text[:2000]}

    raw_steps = (brief.get("steps") or [])[:max(1, min(int(steps), 4))]
    if not raw_steps:
        return {"ok": False, "error": "LLM returned no steps", "brief": brief}
    stamp = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    campaign = {
        "id": stamp,
        "slug": f"campaign-{stamp}-{_slug(title)}",
        "title": title,
        "goal": goal,
        "status": "active",
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "brief": brief.get("brief") or goal,
        "known": brief.get("known") or [],
        "gap": brief.get("gap") or "",
        "risks": brief.get("risks") or [],
        "prior_art_gate": context.get("prior_art_gate"),
        "steps": [],
        "history": [],
    }
    created = []
    rejected = []
    for step in raw_steps:
        try:
            spec = _validate_step(step)
            kind = spec.get("type")
        except ValueError as exc:
            rejected.append({"title": step.get("title"), "error": str(exc)})
            continue
        notes = (
            f"campaign: {campaign['slug']}\n"
            f"why: {step.get('why', '')}\n"
            f"success: {step.get('success_criteria', '')}\n"
            f"stop: {step.get('stop_condition', '')}"
        )
        row = plans.create_plan(
            conn,
            step.get("title") or "Campaign step",
            spec,
            source="campaign",
            hypothesis_key=campaign["slug"],
            notes=notes,
            validate=True,
        )
        created.append(row)
        campaign["steps"].append({
            "plan_id": row["id"],
            "title": row.get("title"),
            "kind": kind,
            "why": step.get("why"),
            "success_criteria": step.get("success_criteria"),
            "stop_condition": step.get("stop_condition"),
            "parent_plan_id": None,
            "role": "initial",
        })
    if not created:
        return {"ok": False, "error": "no valid campaign step", "rejected": rejected, "brief": brief}
    campaign["rejected_steps"] = rejected
    items = _load()
    items.append(campaign)
    _save(items)
    return {"ok": True, "campaign": campaign, "plans": created, "rejected": rejected}


def suggest_branches(conn: sqlite3.Connection, ident: str, n: int = 2,
                     timeout: float = 120.0, budget_tokens: int = 4000,
                     parent: Optional[int] = None) -> Dict[str, Any]:
    """Ask the LLM for alternative next plans and create best-of-N branches."""
    current = get_campaign(ident)
    if not current:
        return {"ok": False, "error": f"campaign not found: {ident}"}
    step_ids = {int(step.get("plan_id")) for step in current.get("steps", [])
                if str(step.get("plan_id", "")).isdigit()}
    if parent is None and current.get("history"):
        candidate = current["history"][-1].get("plan_id")
        if candidate is not None:
            parent = int(candidate)
    if parent is not None and parent not in step_ids:
        return {"ok": False, "error": f"parent plan not in campaign: {parent}"}
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured"}
    recent = pipeline.list_experiments(conn, 6)
    context = {
        "campaign": {
            "brief": current.get("brief"),
            "gap": current.get("gap"),
            "known": current.get("known"),
            "status": current.get("status"),
            "steps": current.get("steps"),
            "history_tail": current.get("history", [])[-5:],
        },
        "capabilities": capabilities.matrix(),
        "recent_experiments": [
            {"slug": e.get("slug"), "status": e.get("status"),
             "best": e.get("best_result")} for e in recent
        ],
        "requested_branches": max(1, min(int(n), 4)),
    }
    client, used_model = create_llm_client(LLMClient, llm, tier="reasoning", timeout=int(timeout))
    try:
        data, payload, text = chat_json_safe(
            client,
            [{"role": "system", "content": BRANCH_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.2,
            max_tokens=min(int(llm.get("max_tokens", 8192)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}
    usage.record_usage(conn, llm.get("provider"), used_model, "campaign_branches", data)
    if not isinstance(payload, dict):
        return {"ok": False, "error": "LLM returned non-JSON", "raw": text[:2000]}
    branches = payload.get("branches") or []
    stamp = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    created = []
    rejected = []
    for index, branch in enumerate(branches[:max(1, min(int(n), 4))], 1):
        try:
            spec = _validate_step(branch)
        except ValueError as exc:
            rejected.append({"title": branch.get("title"), "error": str(exc)})
            continue
        row = plans.create_plan(
            conn,
            f"{branch.get('title') or 'Branch'} [{stamp}-{index}]",
            spec,
            source="campaign",
            hypothesis_key=current["slug"],
            notes=(f"campaign branch {stamp}/{index}\n"
                   f"why: {branch.get('why', '')}\n"
                   f"success: {branch.get('success_criteria', '')}\n"
                   f"stop: {branch.get('stop_condition', '')}"),
            validate=True,
        )
        created.append(row)
        current.setdefault("steps", []).append({
            "plan_id": row["id"],
            "title": row.get("title"),
            "kind": spec.get("type"),
            "why": branch.get("why"),
            "success_criteria": branch.get("success_criteria"),
            "stop_condition": branch.get("stop_condition"),
            "branch_group": stamp,
            "branch_index": index,
            "expected_cost": branch.get("expected_cost"),
            "parent_plan_id": parent,
            "role": "branch",
        })
    if not created:
        return {"ok": False, "error": "no valid branch", "rejected": rejected}
    current.setdefault("branch_groups", []).append({"group": stamp, "plan_ids": [r["id"] for r in created]})
    current["branch_groups"] = current["branch_groups"][-20:]
    items = _load()
    _save([current if c["slug"] == current["slug"] else c for c in items])
    return {"ok": True, "campaign": current, "branches": created, "rejected": rejected,
            "group": stamp}


def _next_plan(conn: sqlite3.Connection, campaign: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ids = [int(s["plan_id"]) for s in campaign.get("steps", [])]
    if not ids:
        return None
    placeholders = ",".join("?" for _ in ids)
    rows = query(
        conn,
        f"SELECT * FROM plans WHERE id IN ({placeholders}) "
        f"AND status NOT IN ('done','failed','partial','rejected','blocked','scaffolded','filled','skipped','superseded') "
        f"ORDER BY id LIMIT 1",
        ids,
    )
    if not rows:
        return None
    item = dict(rows[0])
    item["spec"] = json.loads(item.get("spec_json") or "{}")
    return item


def _reflect(conn: sqlite3.Connection, campaign: Dict[str, Any], plan: Dict[str, Any],
             result: Dict[str, Any], novelty_result: Optional[Dict[str, Any]],
             review_result: Optional[Dict[str, Any]] = None,
             contract_result: Optional[Dict[str, Any]] = None,
             timeout: float = 120.0, budget_tokens: int = 6000) -> Optional[Dict[str, Any]]:
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return None
    context = {
        "campaign": {
            "brief": campaign.get("brief"),
            "gap": campaign.get("gap"),
            "known": campaign.get("known"),
            "steps": campaign.get("steps"),
            "history_tail": campaign.get("history", [])[-3:],
        },
        "plan": {
            "id": plan.get("id"),
            "title": plan.get("title"),
            "kind": plan.get("kind"),
            "spec": plan.get("spec"),
            "notes": plan.get("notes"),
        },
        "result": result,
        "novelty": novelty_result,
        "reviewer": review_result,
        "claim_contract": contract_result,
    }
    client, used_model = create_llm_client(LLMClient, llm, tier="reasoning", timeout=int(timeout))
    try:
        data, ref_obj, text = chat_json_safe(
            client,
            [{"role": "system", "content": REFLECT_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.2,
            max_tokens=min(int(llm.get("max_tokens", 8192)), max(512, budget_tokens)),
        )
    except LLMError:
        return None
    usage.record_usage(conn, llm.get("provider"), used_model, "campaign_reflect", data)
    if isinstance(ref_obj, dict):
        return ref_obj
    return {"assessment": "LLM reflection was not valid JSON", "raw": text[:2000],
            "decision": "needs_human", "next_step": None}


def observe(conn: sqlite3.Connection, ident: str, timeout: float = 120.0,
            budget_tokens: int = 4000) -> Dict[str, Any]:
    """Read-only Observer: analyze campaign state without executing anything."""
    current = get_campaign(ident)
    if not current:
        return {"ok": False, "error": f"campaign not found: {ident}"}
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return {"ok": False, "error": "LLM not configured"}
    plan_rows = _campaign_plans(conn, current)
    recent = pipeline.list_experiments(conn, 6)
    context = {
        "campaign": {
            "brief": current.get("brief"),
            "gap": current.get("gap"),
            "known": current.get("known"),
            "status": current.get("status"),
            "steps": current.get("steps"),
            "history_tail": current.get("history", [])[-5:],
        },
        "plans": [
            {"id": p.get("id"), "status": p.get("status"),
             "kind": p.get("kind"), "spec": p.get("spec")}
            for p in plan_rows
        ],
        "recent_experiments": [
            {"slug": e.get("slug"), "status": e.get("status"),
             "best": e.get("best_result")}
            for e in recent
        ],
        "capabilities": capabilities.matrix(),
    }
    client, used_model = create_llm_client(LLMClient, llm, tier="fast", timeout=int(timeout))
    try:
        data, obs_obj, text = chat_json_safe(
            client,
            [{"role": "system", "content": OBSERVER_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.1,
            max_tokens=min(int(llm.get("max_tokens", 8192)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}
    usage.record_usage(conn, llm.get("provider"), used_model, "campaign_observe", data)
    if isinstance(obs_obj, dict):
        observation = obs_obj
    else:
        observation = {"state": "observer returned non-JSON", "raw": text[:2000],
                       "should_stop": False, "needs_human": True}
    observation["time"] = dt.datetime.now().isoformat(timespec="seconds")
    eid = evidence.record_evidence(
        conn,
        "campaign_observation",
        payload={"campaign": current["slug"], **observation},
    )
    observation["ok"] = True
    observation["evidence_id"] = eid
    current.setdefault("observations", []).append(observation)
    current["observations"] = current["observations"][-20:]
    items = _load()
    _save([current if c["slug"] == current["slug"] else c for c in items])
    return {**observation, "campaign": current}


def _branch_meta(campaign: Dict[str, Any], plan_id: int) -> Optional[Dict[str, Any]]:
    for step in campaign.get("steps", []):
        if int(step.get("plan_id") or -1) == int(plan_id) and step.get("branch_group"):
            return step
    return None


def _skip_sibling_branches(conn: sqlite3.Connection, campaign: Dict[str, Any],
                           plan_id: int, group: str) -> List[int]:
    siblings = [
        int(s["plan_id"]) for s in campaign.get("steps", [])
        if s.get("branch_group") == group and int(s.get("plan_id", -1)) != int(plan_id)
    ]
    skipped = []
    for pid in siblings:
        row = plans.get_plan(conn, str(pid))
        if row and row.get("status") not in ("done", "failed", "rejected", "skipped", "superseded"):
            conn.execute(
                "UPDATE plans SET status='superseded', updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (pid,),
            )
            skipped.append(pid)
    if skipped:
        conn.commit()
        evidence.record_evidence(
            conn,
            "branch_selection",
            payload={"campaign": campaign["slug"], "selected_plan": plan_id,
                     "branch_group": group, "superseded": skipped},
        )
    return skipped


def run_step(conn: sqlite3.Connection, ident: str, autonomous: bool = False,
             fill: bool = False, timeout: float = 90.0,
             budget_tokens: int = 8000,
             with_review: bool = True) -> Dict[str, Any]:
    campaign = get_campaign(ident)
    if not campaign:
        return {"ok": False, "error": f"campaign not found: {ident}"}
    plan = _next_plan(conn, campaign)
    if not plan:
        campaign["status"] = "done"
        _save([c if c["slug"] != campaign["slug"] else campaign for c in _load()])
        return {"ok": True, "status": "done", "campaign": campaign, "message": "no active steps"}
    if plan.get("status") == "proposed" and autonomous:
        plans.approve_plan(conn, str(plan["id"]))
        plan = plans.get_plan(conn, str(plan["id"])) or plan
    elif plan.get("status") == "proposed":
        return {"ok": False, "status": "needs_approval", "plan": plan,
                "message": "run with --autonomous to approve campaign steps"}
    if plan.get("kind") == "needs_model":
        scaffold = plans.scaffold_plan(conn, str(plan["id"]))
        if fill and scaffold.get("run_plan_id"):
            result = plans.fill_plan(
                conn, str(plan["id"]), run=True, attempts=2, timeout=timeout,
                max_seconds=max(60, timeout), max_total_tokens=budget_tokens,
            )
        else:
            result = {"ok": True, "status": "scaffolded", "scaffold": scaffold}
            child = plans.get_plan(conn, str(scaffold.get("run_plan_id"))) if scaffold.get("run_plan_id") else None
            if child:
                campaign["steps"].append({
                    "plan_id": child["id"],
                    "title": child.get("title"),
                    "kind": child.get("kind"),
                    "why": "auto-created workspace model run",
                    "success_criteria": "JSON contract ok + verification.ok",
                    "stop_condition": "failed/timeout",
                    "parent_plan_id": plan["id"],
                    "role": "scaffold_child",
                })
    else:
        result = plans.run_plan(conn, str(plan["id"]), timeout=timeout,
                                max_seconds=timeout)
    branch_meta = _branch_meta(campaign, int(plan["id"]))
    skipped_siblings: List[int] = []
    if branch_meta and result.get("ok") and result.get("status") in ("done", "completed"):
        skipped_siblings = _skip_sibling_branches(
            conn, campaign, int(plan["id"]), branch_meta["branch_group"]
        )
    novelty_result = None
    review_result = None
    contract_result = None
    plan_after = plans.get_plan(conn, str(plan["id"])) or {}
    exp_id = plan_after.get("experiment_id")
    if exp_id:
        try:
            novelty_result = novelty.scan(conn, str(exp_id))
        except Exception as exc:
            novelty_result = {"ok": False, "error": str(exc)}
        try:
            contract_result = contracts.check_experiment(conn, str(exp_id), record=True)
        except Exception as exc:
            contract_result = {"ok": False, "verdict": "unknown", "error": str(exc)}
        if with_review:
            try:
                review_result = review.review_experiment(
                    conn, str(exp_id), timeout=timeout,
                    budget_tokens=min(budget_tokens, 4000),
                )
            except Exception as exc:
                review_result = {"ok": False, "error": str(exc)}
        # Distil the new experiment into research memory before reflection so
        # the LLM sees the lesson even if this campaign stops here.
        try:
            memory.sync_experiments(conn, limit=100)
        except Exception:
            pass
    reflection = _reflect(conn, campaign, plan, result, novelty_result,
                          review_result=review_result,
                          contract_result=contract_result,
                          timeout=timeout, budget_tokens=budget_tokens)
    if reflection and reflection.get("next_step"):
        try:
            spec = _validate_step(reflection["next_step"])
            row = plans.create_plan(
                conn,
                reflection["next_step"].get("title") or "Campaign follow-up",
                spec,
                source="campaign",
                hypothesis_key=campaign["slug"],
                notes=(f"campaign follow-up: {reflection['next_step'].get('why', '')}\n"
                       f"success: {reflection['next_step'].get('success_criteria', '')}"),
                validate=True,
            )
            campaign["steps"].append({
                "plan_id": row["id"],
                "title": row.get("title"),
                "kind": spec.get("type"),
                "why": reflection["next_step"].get("why"),
                "success_criteria": reflection["next_step"].get("success_criteria"),
                "stop_condition": reflection["next_step"].get("stop_condition"),
                "parent_plan_id": plan["id"],
                "role": "follow_up",
            })
            reflection["created_plan_id"] = row["id"]
        except Exception as exc:
            reflection["rejected_next_step"] = str(exc)
    try:
        memory.record_campaign_decision(conn, campaign["slug"], reflection, int(plan["id"]))
    except Exception:
        pass
    campaign["history"].append({
        "time": dt.datetime.now().isoformat(timespec="seconds"),
        "plan_id": plan["id"],
        "title": plan.get("title"),
        "result_status": result.get("status"),
        "ok": result.get("ok"),
        "novelty_risk": (novelty_result or {}).get("novelty_risk"),
        "review_verdict": (review_result or {}).get("verdict"),
        "contract_verdict": (contract_result or {}).get("verdict"),
        "branch_group": branch_meta.get("branch_group") if branch_meta else None,
        "skipped_siblings": skipped_siblings,
        "reflection": reflection,
    })
    if reflection and reflection.get("decision") == "stop":
        campaign["status"] = "done"
    elif not _next_plan(conn, campaign):
        campaign["status"] = "done"
    else:
        campaign["status"] = "active"
    items = _load()
    _save([campaign if c["slug"] == campaign["slug"] else c for c in items])
    return {"ok": bool(result.get("ok")), "campaign": campaign, "plan": plan,
            "result": result, "novelty": novelty_result,
            "review": review_result, "contract": contract_result,
            "reflection": reflection,
            "branch_group": branch_meta.get("branch_group") if branch_meta else None,
            "skipped_siblings": skipped_siblings}


def run(conn: sqlite3.Connection, ident: str, steps: int = 2, autonomous: bool = False,
        fill: bool = False, timeout: float = 90.0,
        budget_tokens: int = 12000) -> Dict[str, Any]:
    results = []
    spent = 0
    for _ in range(max(1, min(int(steps), 6))):
        step = run_step(conn, ident, autonomous=autonomous, fill=fill,
                        timeout=timeout, budget_tokens=max(1000, budget_tokens - spent))
        results.append(step)
        # Approximate token accounting from the persisted usage table.
        row = query(conn, "SELECT COALESCE(SUM(total_tokens),0) AS n FROM llm_usage")[0]
        spent = int(row["n"] or 0)
        if not step.get("ok") and step.get("status") in ("needs_approval", "done"):
            break
        if step.get("campaign", {}).get("status") == "done":
            break
    return {"ok": all(r.get("ok") for r in results) if results else False,
            "ran": len(results), "results": results,
            "campaign": get_campaign(ident)}
