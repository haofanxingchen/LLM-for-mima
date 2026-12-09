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
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from . import explore
from .config import KB_DIR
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
        if p.get("kind") == "linear_hull":
            from .analysis import gift_linear_hull

            hull = gift_linear_hull.estimate(
                p["rounds"],
                max_trails=p.get("max_trails", 3),
                timeout=p.get("timeout", timeout),
            )
            return {
                "kind": "linear_hull",
                "status": "completed" if hull.get("ok") else "error",
                "best": {
                    "rounds": hull.get("rounds"),
                    "probability_log2": hull.get("best_correlation_log2"),
                    "lower_bound_log2": hull.get("log2_sum_squares"),
                    "gap_log2": hull.get("gap_sq_vs_best"),
                },
                "trail_count": hull.get("trail_count"),
            }
        if p.get("cipher") == "present":
            from .analysis import present_hull as hull_mod
        else:
            from .analysis import gift_hull as hull_mod

        hull = hull_mod.estimate(
            p["rounds"],
            max_trails=p.get("max_trails", 3),
            timeout=p.get("timeout", timeout),
        )
        return {
            "kind": "hull",
            "status": "completed" if hull.get("ok") else "error",
            "best": {
                "rounds": hull.get("rounds"),
                "probability_log2": hull.get("best_log2"),
                "lower_bound_log2": hull.get("log2_lower_bound"),
                "gap_log2": hull.get("gap_log2"),
            },
            "trail_count": hull.get("trail_count"),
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


def run_loop(
    since: str = "2025-01-01",
    limit: int = 20,
    run_pilots: int = 1,
    allow_proxy: bool = False,
    rerun: bool = False,
    timeout: float = 60.0,
    fallback: bool = True,
) -> Dict[str, Any]:
    conn = init_db()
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

    _save([_serialize(h) for h in hypotheses])

    fallback_result = None
    if not ran and fallback:
        fallback_result = _run_fallback(conn, timeout=timeout)

    lines = [
        "# 自主探索循环日志",
        "",
        f"- time: `{dt.datetime.now().isoformat(timespec='seconds')}`",
        f"- since: `{since}`",
        f"- hypotheses: {len(hypotheses)}",
        f"- pilots_run: {len(ran)}",
        f"- fallback_run: {bool(fallback_result)}",
        "",
        "| 状态 | 分数 | 假设 | 风险 | 结果 |",
        "| --- | ---: | --- | --- | --- |",
    ]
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
    }
