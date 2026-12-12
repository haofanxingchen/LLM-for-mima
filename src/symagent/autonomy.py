"""Persistent autonomous exploration loop.

This wraps the hypothesis generator with:
- a small YAML memory of hypotheses and outcomes;
- live novelty checks;
- bounded pilot execution;
- a Markdown log.

It is still a research assistant, not an oracle: failed/needs_model hypotheses
are recorded explicitly.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from . import explore, usage
from .agent.llm import LLMClient, LLMError
from .config import KB_DIR, load_config
from .db import init_db

STORE = KB_DIR / "exploration" / "hypotheses.yaml"
STATE = KB_DIR / "exploration" / "worker-state.yaml"

FALLBACKS = [
    {"kind": "research", "cipher": "gift", "method": "differential", "max_rounds": 6, "engine": "cpsat", "timeout": 120},
    {"kind": "research", "cipher": "gift", "method": "linear", "max_rounds": 8, "engine": "cpsat", "timeout": 120},
    {"kind": "research", "cipher": "present", "method": "differential", "max_rounds": 6, "engine": "cpsat", "timeout": 60},
    {"kind": "research", "cipher": "present", "method": "linear", "max_rounds": 6, "engine": "cpsat", "timeout": 60},
    {"kind": "hull", "cipher": "gift", "rounds": 5, "max_trails": 3, "timeout": 120},
    {"kind": "linear_hull", "cipher": "gift", "rounds": 6, "max_trails": 3, "timeout": 120},
    {"kind": "research", "cipher": "gift", "method": "differential", "max_rounds": 5, "engine": "cpsat", "timeout": 90},
    {"kind": "research", "cipher": "gift", "method": "linear", "max_rounds": 7, "engine": "cpsat", "timeout": 90},
    {"kind": "research", "cipher": "simon", "method": "differential", "max_rounds": 8, "engine": "cpsat", "timeout": 60},
    {"kind": "research", "cipher": "sm4", "method": "differential", "max_rounds": 5, "engine": "cpsat", "timeout": 90},
]


def _load_state() -> Dict[str, Any]:
    if not STATE.exists():
        return {}
    return yaml.safe_load(STATE.read_text(encoding="utf-8")) or {}


def _save_state(state: Dict[str, Any]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(yaml.safe_dump(state, allow_unicode=True, sort_keys=False), encoding="utf-8")


def _run_fallback(conn, timeout: float) -> Dict[str, Any]:
    state = _load_state()
    idx = int(state.get("fallback_index", 0)) % len(FALLBACKS)
    spec = dict(FALLBACKS[idx])
    state["fallback_index"] = (idx + 1) % len(FALLBACKS)
    state["last_fallback"] = spec
    _save_state(state)
    if spec["kind"] in ("hull", "linear_hull"):
        hypothesis = {"pilot": spec}
        return {"spec": spec, "result": run_pilot(conn, hypothesis, timeout=timeout)}
    from .research import pipeline

    exp = pipeline.run_experiment(
        conn,
        spec["cipher"],
        method=spec["method"],
        max_rounds=spec["max_rounds"],
        engine=spec["engine"],
        timeout=min(timeout, spec["timeout"]),
    )
    best = exp.get("best_result") or {}
    return {
        "spec": spec,
        "result": {
            "experiment": exp["slug"],
            "status": exp["status"],
            "best": {
                "rounds": best.get("rounds"),
                "probability_log2": best.get("probability_log2"),
                "active_sboxes": best.get("active_sboxes"),
                "input_diff": best.get("input_diff"),
                "output_diff": best.get("output_diff"),
                "verified": best.get("verified"),
            },
            "report_path": exp.get("report_path"),
        },
    }


def _key(h: Dict[str, Any]) -> str:
    return f"{h['idea'].slug}::{h['target'].slug}"


def _load() -> Dict[str, Any]:
    if not STORE.exists():
        return {}
    data = yaml.safe_load(STORE.read_text(encoding="utf-8")) or {}
    return {item["key"]: item for item in data.get("hypotheses", []) if item.get("key")}


def _save(items: List[Dict[str, Any]]) -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    STORE.write_text(
        yaml.safe_dump({"hypotheses": items}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


PLAN_STORE = KB_DIR / "exploration" / "llm-plans.yaml"

PLANNER_PROMPT = """你是 SymAgent 的密码学研究规划器。
你只输出 JSON，不要 Markdown，不要解释。
目标：从给定假设中选一个最可能在 1-3 天内产出可复核结果的方向，或者明确说需要先实现哪个模型。
约束：
- 不得声称“首次/新颖”；novelty 只能写“需查文献确认”。
- `kind=executable` 只允许用于候选中 `has_pilot=true` 且 `proxy=false` 的方向。
- 没有 direct pilot 时，必须写 `kind=needs_model`，并明确模型名称、输入/输出、需要的引擎和最小 pilot。
- 不要因为“已有某个求解器”就假设某个攻击模型已经实现。
- 不要建议重复已有的 PRESENT 5 轮基线。
- `run_spec` 必须是平台已实现的类型之一：
  - research: 必填 cipher(present/gift/speck), method(differential/linear), max_rounds(1..12), engine(auto/sat/cpsat/milp/arx-dp-beam)
  - hull: 必填 cipher(present/gift), rounds(1..8), max_trails(1..50); 可选 method(differential/linear)
  - linear_hull: 必填 cipher(present/gift), rounds(1..8), max_trails(1..50)
  - sample: 必填 cipher=gift, rounds(1..12), input_diff/output_diff hex
  - workspace_script: 必填 path(相对 workspace)
- 如果候选只提供 proxy pilot，不要把它包装成 executable。
- 如果只是想跑平台已有搜索/采样作为基线，但候选没有 direct pilot，请用 `kind=proxy`，并在 why 里写明“只产出基线，不验证迁移假设”。
JSON 结构：
{
  "recommended": {
    "title": "...",
    "why": "...",
    "kind": "executable|proxy|needs_model",
    "experiment_spec": "...",
    "run_spec": {"type": "research|hull|linear_hull|sample|workspace_script"},
    "model_to_build": "...",
    "novelty_check": "...",
    "risk": "low|medium|high"
  },
  "alternatives": [{"title": "...", "why": "..."}]
}"""


def _llm_plan(conn, hypotheses: List[Dict[str, Any]], timeout: float = 120.0) -> Optional[Dict[str, Any]]:
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return None
    candidates = [
        {
            "title": h["title"],
            "status": h.get("status", "new"),
            "score": h["score"],
            "kb_gap": h["kb_gap"],
            "novelty_risk": h.get("novelty_risk"),
            "attack_type": h.get("attack_type"),
            "has_pilot": bool(h.get("pilot")),
            "proxy": bool((h.get("pilot") or {}).get("proxy")),
            "pilot": h.get("pilot"),
            "idea": {
                "slug": h["idea"].slug,
                "description": h["idea"].description,
                "technique": h["idea"].technique,
            },
            "target": {
                "slug": h["target"].slug,
                "name": h["target"].name,
                "structure": h["target"].structure,
            },
            "recent_titles": [x.get("title") for x in (h.get("live_hits") or [])[:5]],
        }
        for h in hypotheses
        if h.get("status") in ("needs_model", "proxy_only", "new")
    ][:10]
    if not candidates:
        return None
    from .research import pipeline as pipeline_mod

    recent_experiments = []
    for exp in pipeline_mod.list_experiments(conn, 5):
        best = exp.get("best_result") or {}
        recent_experiments.append({
            "slug": exp.get("slug"),
            "cipher": exp.get("cipher_slug"),
            "method": exp.get("method"),
            "status": exp.get("status"),
            "best_rounds": best.get("rounds"),
            "probability_log2": best.get("probability_log2"),
            "lower_bound_log2": best.get("log2_lower_bound"),
        })
    context = {
        "candidates": candidates,
        "recent_experiments": recent_experiments,
        "hint": "不要重复 recent_experiments 中已经完成且没有新参数的实验。",
    }
    client = LLMClient(llm.get("base_url", ""), llm.get("api_key", ""), llm.get("model", ""), timeout=int(timeout))
    try:
        data = client.chat(
            [
                {"role": "system", "content": PLANNER_PROMPT},
                {"role": "user", "content": json.dumps(context, ensure_ascii=False)},
            ],
            temperature=0.2,
            max_tokens=int(llm.get("max_tokens", 4096)),
        )
    except LLMError as exc:
        return {"error": str(exc)}
    usage.record_usage(conn, llm.get("provider"), llm.get("model"), "planner", data)
    text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()
    try:
        plan = json.loads(text)
    except json.JSONDecodeError:
        return {"error": "LLM returned non-JSON", "raw": text[:2000]}
    rec = plan.get("recommended") or {}
    direct_available = any(c.get("has_pilot") and not c.get("proxy") for c in candidates)
    try:
        from . import plans as plans_mod

        run_spec = dict(rec.get("run_spec") or {})
        if rec.get("kind") == "needs_model":
            run_spec = {
                "type": "needs_model",
                "model_to_build": rec.get("model_to_build") or "需要先实现该方向的模型和最小 pilot",
            }
        else:
            try:
                run_spec = plans_mod.validate_plan_spec(run_spec)
            except ValueError as exc:
                rec["kind"] = "needs_model"
                rec["why"] = (rec.get("why") or "") + f" [自动修正：run_spec 无效：{exc}]"
                run_spec = {
                    "type": "needs_model",
                    "model_to_build": rec.get("model_to_build") or f"需要补齐结构化 run_spec：{exc}",
                }
            else:
                if rec.get("kind") == "proxy":
                    run_spec["proxy"] = True
                elif not direct_available:
                    # A concrete but hypothesis-proxy experiment is still useful:
                    # mark it explicitly instead of pretending it validates the
                    # transfer hypothesis, or forcing a redundant model build.
                    rec["kind"] = "proxy"
                    run_spec["proxy"] = True
                    rec["why"] = (rec.get("why") or "") + (
                        " [自动标注：proxy 实验，只产出平台基线，不验证迁移假设本身]"
                    )
        if rec.get("model_to_build") and "model_to_build" not in run_spec:
            run_spec["model_to_build"] = rec.get("model_to_build")
        rec["run_spec"] = run_spec
        plan["recommended"] = rec
        row = plans_mod.create_plan(
            conn,
            rec.get("title", "LLM plan"),
            run_spec,
            source="llm",
            hypothesis_key=rec.get("title"),
            notes=rec.get("why"),
            validate=True,
        )
        plan["plan_id"] = row["id"]
        plan["plan_slug"] = row["slug"]
    except Exception as exc:
        plan["plan_error"] = str(exc)
    plan["_time"] = dt.datetime.now().isoformat(timespec="seconds")
    history = []
    if PLAN_STORE.exists():
        history = (yaml.safe_load(PLAN_STORE.read_text(encoding="utf-8")) or {}).get("plans", [])
    history.append(plan)
    PLAN_STORE.parent.mkdir(parents=True, exist_ok=True)
    PLAN_STORE.write_text(
        yaml.safe_dump({"plans": history[-50:]}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return plan


def _merge_serialized(serialized: List[Dict[str, Any]],
                      stored: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = {item["key"] for item in serialized}
    merged = list(serialized)
    for key, previous in stored.items():
        if key not in seen:
            merged.append(previous)
    return merged


def _serialize(h: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "key": _key(h),
        "idea": h["idea"].slug,
        "idea_name": h["idea"].name,
        "target": h["target"].slug,
        "title": h["title"],
        "attack_type": h["attack_type"],
        "score": h["score"],
        "kb_gap": h["kb_gap"],
        "recent_count": h.get("recent_count", 0),
        "novelty_risk": h.get("novelty_risk"),
        "status": h.get("status", "new"),
        "pilot": h.get("pilot"),
        "pilot_result": h.get("pilot_result"),
        "live_titles": [x.get("title") for x in (h.get("live_hits") or [])],
    }


def run_pilot(conn, hypothesis: Dict[str, Any], timeout: float = 60.0) -> Dict[str, Any]:
    p = hypothesis.get("pilot")
    if not p:
        return {"status": "needs_model"}
    if p.get("kind") in ("hull", "linear_hull"):
        from .research import pipeline as pipeline_mod

        exp = pipeline_mod.run_hull_experiment(
            conn,
            p.get("cipher", "present"),
            method="linear" if p.get("kind") == "linear_hull" else "differential",
            rounds=p["rounds"],
            max_trails=p.get("max_trails", 3),
            timeout=p.get("timeout", timeout),
        )
        best = exp.get("best_result") or {}
        return {
            "kind": p.get("kind"),
            "status": exp.get("status"),
            "experiment": exp.get("slug"),
            "best": {
                "rounds": best.get("rounds"),
                "probability_log2": best.get("probability_log2"),
                "lower_bound_log2": best.get("log2_lower_bound"),
                "gap_log2": best.get("gap_log2"),
            },
            "trail_count": best.get("trail_count"),
            "report_path": exp.get("report_path"),
        }
    from .research import pipeline

    exp = pipeline.run_experiment(
        conn,
        p["cipher"],
        method=p["method"],
        max_rounds=p["max_rounds"],
        engine=p["engine"],
        timeout=timeout,
    )
    best = exp.get("best_result") or {}
    return {
        "experiment": exp["slug"],
        "status": exp["status"],
        "best": {
            "rounds": best.get("rounds"),
            "probability_log2": best.get("probability_log2"),
            "active_sboxes": best.get("active_sboxes"),
            "input_diff": best.get("input_diff"),
            "output_diff": best.get("output_diff"),
            "verified": best.get("verified"),
        },
        "report_path": exp.get("report_path"),
    }


def run_literature_cycle(conn, sources: str = "openalex,crossref,arxiv,eprint",
                         max_queries: int = 8,
                         out: Optional[str] = "docs/literature-auto-report.md") -> Dict[str, Any]:
    """Run one gap-driven literature cycle without letting network errors stop research."""
    try:
        from . import literature_auto

        return literature_auto.auto_cycle(
            conn,
            sources=sources,
            max_queries=max_queries,
            out=out,
        )
    except Exception as exc:  # network / API / YAML errors must not abort the loop
        return {"error": str(exc)}


def run_loop(
    since: str = "2025-01-01",
    limit: int = 20,
    run_pilots: int = 1,
    allow_proxy: bool = False,
    rerun: bool = False,
    timeout: float = 60.0,
    fallback: bool = True,
    hybrid: bool = False,
    run_approved: int = 0,
    literature: bool = False,
    literature_sources: str = "openalex,crossref,arxiv,eprint",
    literature_max_queries: int = 8,
) -> Dict[str, Any]:
    conn = init_db()
    literature_report = None
    if literature:
        literature_report = run_literature_cycle(
            conn,
            sources=literature_sources,
            max_queries=literature_max_queries,
        )
    hypotheses = explore.generate(conn, since=since, limit=limit)
    stored = _load()
    for h in hypotheses:
        prev = stored.get(_key(h))
        if prev:
            h["status"] = prev.get("status", "new")
            h["pilot_result"] = prev.get("pilot_result")
    explore.live_check(hypotheses, since=since, limit=5)
    hypotheses.sort(key=lambda h: h["score"], reverse=True)

    ran: List[Dict[str, Any]] = []
    for h in hypotheses:
        if len(ran) >= run_pilots:
            break
        if h.get("status") == "piloted" and not rerun:
            continue
        p = h.get("pilot")
        if not p:
            h["status"] = "needs_model"
            continue
        if p.get("proxy") and not allow_proxy:
            h["status"] = "proxy_only"
            continue
        result = run_pilot(conn, h, timeout=timeout)
        h["pilot_result"] = result
        h["status"] = "piloted" if result.get("status") == "completed" else "pilot_failed"
        ran.append(h)

    serialized = [_serialize(h) for h in hypotheses]
    # Preserve hypotheses that were not regenerated in this shorter run;
    # otherwise `--limit 5` would silently delete the rest of the memory.
    _save(_merge_serialized(serialized, stored))

    fallback_result = None
    if not ran and fallback:
        fallback_result = _run_fallback(conn, timeout=timeout)

    llm_plan = _llm_plan(conn, hypotheses) if hybrid else None
    approved_result = None
    if run_approved:
        from . import plans as plans_mod

        approved_result = plans_mod.run_approved(conn, limit=run_approved, timeout=timeout)

    lines = []
    if literature_report:
        lines.extend([
            "## 文献自动更新",
            "",
            f"- error: {literature_report.get('error')}" if literature_report.get("error")
            else f"- 新增/提升：{((literature_report.get('promotion') or {}).get('promoted', 0))} 条",
            "",
        ])
    lines.extend([
        "# 自主探索循环日志",
        "",
        f"- time: `{dt.datetime.now().isoformat(timespec='seconds')}`",
        f"- since: `{since}`",
        f"- hypotheses: {len(hypotheses)}",
        f"- literature: {bool(literature_report)}",
        f"- pilots_run: {len(ran)}",
        f"- fallback_run: {bool(fallback_result)}",
        "",
        "| 状态 | 分数 | 假设 | 风险 | 结果 |",
        "| --- | ---: | --- | --- | --- |",
    ])
    for h in hypotheses:
        r = h.get("pilot_result") or {}
        best = r.get("best") or {}
        result = "-"
        if r:
            if r.get("kind") in ("hull", "linear_hull"):
                result = f"{r.get('kind')} best=2^{best.get('probability_log2')} lower=2^{best.get('lower_bound_log2')}"
            else:
                result = f"{r.get('experiment')} best={best.get('rounds')}"
        lines.append(
            f"| {h.get('status', 'new')} | {h['score']} | {h['title']} | "
            f"{h.get('novelty_risk', '-')} | {result} |"
        )
    if fallback_result:
        spec = fallback_result.get("spec") or {}
        result = fallback_result.get("result") or {}
        best = result.get("best") or {}
        lines.append("")
        lines.append("## fallback")
        lines.append("")
        lines.append(f"- spec: `{spec}`")
        lines.append(
            f"- result: `{result.get('experiment', result.get('kind', '-'))}` "
            f"status={result.get('status')} best={best.get('rounds')} "
            f"value={best.get('probability_log2')}"
        )
    if llm_plan:
        lines.append("")
        lines.append("## LLM 规划")
        lines.append("")
        if llm_plan.get("error"):
            lines.append(f"- error: {llm_plan['error']}")
        else:
            rec = llm_plan.get("recommended") or {}
            lines.append(f"- plan: `{llm_plan.get('plan_slug', '-')}` (id={llm_plan.get('plan_id', '-')})")
            lines.append(f"- 推荐：{rec.get('title')}")
            lines.append(f"- 类型：{rec.get('kind')}")
            lines.append(f"- 理由：{rec.get('why')}")
            lines.append(f"- 实验：`{rec.get('experiment_spec')}`")
            lines.append(f"- 建模：`{rec.get('model_to_build')}`")
            lines.append(f"- 风险：{rec.get('risk')}")
    if approved_result:
        lines.append("")
        lines.append("## 已审批计划")
        lines.append("")
        lines.append(f"- ran: {approved_result.get('ran')}")
        for item in approved_result.get("results", []):
            lines.append(
                f"- plan #{item.get('plan_id')}: ok={item.get('ok')} status={item.get('status')}"
            )
    log_path = Path("docs/autonomy-log.md")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "hypotheses": len(hypotheses),
        "pilots_run": len(ran),
        "store": str(STORE),
        "log": str(log_path),
        "ran": [
            {"title": h["title"], "status": h["status"], "result": h.get("pilot_result")}
            for h in ran
        ],
        "fallback": fallback_result,
        "llm_plan": llm_plan,
        "approved": approved_result,
        "literature": literature_report,
    }
