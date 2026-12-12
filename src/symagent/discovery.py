"""A small end-to-end discovery loop.

This is deliberately thin: it composes existing, auditable pieces rather than
inventing a second research pipeline.

    search (pipeline.run_experiment)
      -> independent model verification (already inside the pipeline)
      -> statistical fresh-key verification (distinguisher.py)
      -> two linked experiments + report

The point is to make the L1 -> L2 transition explicit: a solver-verified trail
is not automatically an observable distinguisher.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

from .config import DATA_DIR
from .research import pipeline


def run(
    conn: sqlite3.Connection,
    cipher: str,
    method: str = "differential",
    max_rounds: int = 3,
    samples: int = 20000,
    timeout: float = 60.0,
    seed: Optional[int] = None,
    variant: Optional[str] = None,
) -> Dict[str, Any]:
    method = method.lower()
    search_exp = pipeline.run_experiment(
        conn, cipher, method, max_rounds=max_rounds, objective="weight",
        timeout=timeout, variant=variant, engine="auto",
    )
    best = search_exp.get("best_result") or {}
    rounds = best.get("rounds")
    if not rounds:
        return {
            "ok": False,
            "stage": "search",
            "reason": "no verified trail found",
            "search_experiment": search_exp,
        }

    boundary = str(best.get("model_boundary") or "").strip()
    if boundary:
        # Reduced-round / component models cannot be statistically confirmed
        # against a full-cipher reference implementation.  Record the model
        # experiment and stop before the fresh-key stage instead of failing
        # or pretending the boundary is a full-cipher distinguisher.
        report_dir = DATA_DIR / "reports"
        report_dir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        report_path = report_dir / f"discovery-{cipher}-{method}-{stamp}.md"
        report_path.write_text(
            "\n".join([
                f"# Discovery loop: {cipher} / {method} (model-only)",
                "",
                f"- 搜索实验：`{search_exp.get('slug')}`（{search_exp.get('report_path')}）",
                f"- 轮数：{rounds}",
                f"- 模型边界：{boundary}",
                f"- 概率：2^({best.get('probability_log2')})",
                f"- 输入差：`{best.get('input_diff')}`",
                f"- 输出差：`{best.get('output_diff')}`",
                "",
                "> 该模型是 reduced-round / component 模型，未做 fresh-key 统计确认；",
                "> 结论标记为 model_verified_only，不写成完整 cipher 区分器。",
                "",
            ]),
            encoding="utf-8",
        )
        return {
            "ok": True,
            "stage": "model_only",
            "cipher": cipher,
            "method": method,
            "rounds": rounds,
            "verdict": "model_verified_only",
            "model_boundary": boundary,
            "search_experiment": {
                "id": search_exp.get("id"),
                "slug": search_exp.get("slug"),
                "report_path": search_exp.get("report_path"),
                "benchmark": search_exp.get("benchmark_comparison"),
            },
            "report_path": str(report_path),
        }

    if method == "differential":
        stat_exp = pipeline.run_distinguisher_experiment(
            conn, cipher, method="differential", rounds=int(rounds),
            input_diff=best.get("input_diff"), output_diff=best.get("output_diff"),
            variant=variant, samples=samples, seed=seed,
        )
    elif method == "linear":
        stat_exp = pipeline.run_distinguisher_experiment(
            conn, cipher, method="linear", rounds=int(rounds),
            input_mask=best.get("input_mask"), output_mask=best.get("output_mask"),
            variant=variant, samples=samples, seed=seed,
        )
    else:
        raise ValueError("discover supports differential or linear")

    evaluation = stat_exp.get("best_result") or {}
    verdict = evaluation.get("verdict")
    report_dir = DATA_DIR / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    report_path = report_dir / f"discovery-{cipher}-{method}-{stamp}.md"
    report_path.write_text(
        "\n".join([
            f"# Discovery loop: {cipher} / {method}",
            "",
            f"- 搜索实验：`{search_exp.get('slug')}`（{search_exp.get('report_path')}）",
            f"- 统计实验：`{stat_exp.get('slug')}`（{stat_exp.get('report_path')}）",
            f"- 轮数：{rounds}",
            f"- 判定：**{verdict}**",
            "",
            "## 搜索实验",
            "",
            f"- 状态：{search_exp.get('status')}",
            f"- 基准：`{json.dumps(search_exp.get('benchmark_comparison'), ensure_ascii=False)}`",
            "",
            "## 统计复核",
            "",
            f"- confirmed：{evaluation.get('confirmed')}",
            f"- p 值：{evaluation.get('p_value')}",
            f"- 数据复杂度：{evaluation.get('encryptions')} encryptions",
            "",
            "> L1（模型复核）不等于 L2（统计可区分），也不等于 L3（新颖）。",
            "",
        ]),
        encoding="utf-8",
    )
    return {
        "ok": bool(evaluation.get("ok")),
        "stage": "finished",
        "cipher": cipher,
        "method": method,
        "rounds": rounds,
        "verdict": verdict,
        "confirmed": evaluation.get("confirmed"),
        "search_experiment": {
            "id": search_exp.get("id"),
            "slug": search_exp.get("slug"),
            "report_path": search_exp.get("report_path"),
            "benchmark": search_exp.get("benchmark_comparison"),
        },
        "statistical_experiment": {
            "id": stat_exp.get("id"),
            "slug": stat_exp.get("slug"),
            "report_path": stat_exp.get("report_path"),
            "evaluation": evaluation,
        },
        "report_path": str(report_path),
    }
