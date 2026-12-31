"""Interactive Family x Attack Method Cryptographic Security Heatmap Engine (Wave-40).

Aggregates all verified ciphers and SOTA attack benchmarks into a structured
(Cipher Family x Canonical Attack Method) coverage & security-margin matrix
for visual research gap discovery, CSV export, and Overleaf LaTeX booktabs tables.
"""

from __future__ import annotations

import csv
import io
import sqlite3
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from .db import query, utcnow

METHOD_BUCKETS: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("differential", "差分 / 截断 / 不可能", ("differential", "truncated-diff", "impossible-diff", "improbable-diff", "diff-mitm")),
    ("linear", "线性 / 零相关 / 相关", ("linear", "zero-correlation", "fast-correlation", "correlation")),
    ("differential_linear", "差分-线性 (DL)", ("differential-linear", "dl")),
    ("boomerang_rectangle", "回旋镖 / 矩形", ("boomerang", "rectangle")),
    ("integral_cube", "积分 / 立方 / 零和", ("integral", "cube", "zero-sum", "division", "saturation")),
    ("mitm_biclique", "MitM / 双团 / 猜测 / 滑移", ("mitm", "biclique", "guess", "slide", "rotational", "meet-in-the-middle")),
    ("algebraic_zk", "代数 / Gröbner / 子空间", ("algebraic", "groebner", "cico", "linearization", "subspace", "invariant", "interpolation")),
    ("hash_col_pre", "碰撞 / 原像 / 反弹", ("collision", "preimage", "rebound", "herding")),
    ("committing_mode", "模式 / 承诺 / 伪造 / 界", ("committing", "nonce", "mode", "forgery", "birthday", "prf-", "keystream", "padding", "weak-key", "distinguisher", "key-recovery")),
    ("sca_quantum_ml", "量子 / 侧信道 / 神经", ("quantum", "fault", "side-channel", "neural", "white-box")),
]


def classify_attack_bucket(attack_type: str) -> str:
    at = str(attack_type or "").strip().lower()
    # Specific multi-word matches first so differential-linear doesn't fall into differential
    if "differential-linear" in at or at == "dl":
        return "differential_linear"
    if "boomerang" in at or "rectangle" in at:
        return "boomerang_rectangle"
    if "neural" in at or "quantum" in at or "fault" in at or "side-channel" in at or "white-box" in at:
        return "sca_quantum_ml"
    for key, _, needles in METHOD_BUCKETS:
        if any(n in at for n in needles):
            return key
    return "committing_mode"


def build_security_heatmap(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Compute live Family x Method coverage & security margin matrix across the entire KB."""
    c_rows = [dict(r) for r in query(conn, "SELECT slug, name, family, rounds FROM ciphers ORDER BY slug")]
    by_slug = {c["slug"]: c for c in c_rows}
    family_totals: Dict[str, int] = defaultdict(int)
    for c in c_rows:
        family_totals[str(c.get("family") or "other").lower()] += 1

    a_rows = [
        dict(r)
        for r in query(
            conn,
            "SELECT cipher_slug, attack_type, rounds_broken, distinguisher_rounds, total_rounds, year "
            "FROM attacks WHERE verified=1",
        )
    ]

    # Per (family, bucket) track distinct ciphers, attack counts, and security margins
    cell_attacks: Dict[Tuple[str, str], int] = defaultdict(int)
    cell_ciphers: Dict[Tuple[str, str], Dict[str, float]] = defaultdict(dict)  # slug -> min margin

    for a in a_rows:
        slug = str(a["cipher_slug"])
        c = by_slug.get(slug)
        if not c:
            continue
        fam = str(c.get("family") or "other").lower()
        bucket = classify_attack_bucket(str(a.get("attack_type") or ""))
        cell_attacks[(fam, bucket)] += 1

        tot = a.get("total_rounds") or c.get("rounds") or 0
        brk = a.get("rounds_broken") or a.get("distinguisher_rounds") or 0
        if tot and tot > 0 and brk and brk > 0:
            margin = max(0.0, min(100.0, round(100.0 * (tot - brk) / float(tot), 1)))
        else:
            margin = 50.0
        prev = cell_ciphers[(fam, bucket)].get(slug)
        if prev is None or margin < prev:
            cell_ciphers[(fam, bucket)][slug] = margin

    families = [f for f, _ in sorted(family_totals.items(), key=lambda kv: (-kv[1], kv[0]))]
    buckets = [{"key": k, "label": lbl} for k, lbl, _ in METHOD_BUCKETS]

    matrix: List[Dict[str, Any]] = []
    hotspots: List[Dict[str, Any]] = []
    for fam in families:
        total_f = family_totals[fam]
        row_cells = []
        for k, lbl, _ in METHOD_BUCKETS:
            cnt = cell_attacks.get((fam, k), 0)
            cmap = cell_ciphers.get((fam, k), {})
            dc = len(cmap)
            cov = round(100.0 * dc / max(1, total_f), 1)
            avg_m = round(sum(cmap.values()) / len(cmap), 1) if cmap else None
            min_m = round(min(cmap.values()), 1) if cmap else None
            samples = sorted(cmap.keys())[:4]
            cell = {
                "family": fam,
                "bucket": k,
                "bucket_label": lbl,
                "attack_count": cnt,
                "distinct_ciphers": dc,
                "family_total_ciphers": total_f,
                "coverage_pct": cov,
                "avg_margin_pct": avg_m,
                "min_margin_pct": min_m,
                "sample_ciphers": samples,
                "lit_review_url": f"/lit-review?family={quote(fam)}",
                "director_url": f"/director?topic={quote(f'系统评估 {fam} 族对称密码的 {lbl} 安全边界与研究空白')}",
            }
            row_cells.append(cell)
            if cnt == 0 and total_f >= 8:
                hotspots.append({
                    "family": fam,
                    "bucket": k,
                    "bucket_label": lbl,
                    "family_total_ciphers": total_f,
                    "director_url": cell["director_url"],
                })
        matrix.append({"family": fam, "cipher_count": total_f, "cells": row_cells})

    return {
        "ok": True,
        "generated_at": utcnow(),
        "total_ciphers": len(c_rows),
        "total_verified_attacks": len(a_rows),
        "families": families,
        "buckets": buckets,
        "matrix": matrix,
        "zero_coverage_hotspots": hotspots[:15],
    }


def to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    header = ["family", "ciphers"] + [b["key"] for b in report["buckets"]]
    w.writerow(header)
    for row in report["matrix"]:
        w.writerow([row["family"], row["cipher_count"]] + [f"{c['distinct_ciphers']} ({c['attack_count']} atk)" for c in row["cells"]])
    return buf.getvalue()


def to_latex_table(report: Dict[str, Any]) -> str:
    buckets = report["buckets"]
    cols = "lr" + "r" * len(buckets)
    short_heads = ["Diff", "Lin", "DL", "Boom", "Int/C", "MitM", "Alg", "Hash", "Mode", "Q/SCA"]
    lines = [
        "% Auto-generated by SymAgent Security Heatmap Engine",
        f"% Total Ciphers: {report['total_ciphers']} | Verified Attacks: {report['total_verified_attacks']}",
        "\\begin{table*}[htbp]",
        "\\centering",
        "\\caption{SymAgent Family $\\times$ Attack-Method Coverage Matrix (Distinct Ciphers / Verified Attacks).}",
        "\\label{tab:symagent-security-heatmap}",
        f"\\begin{{tabular}}{{{cols}}}",
        "\\toprule",
        "Family & Ciphers & " + " & ".join(short_heads[: len(buckets)]) + " \\\\",
        "\\midrule",
    ]
    for row in report["matrix"]:
        fam = str(row["family"]).replace("_", r"\_")
        vals = [f"{c['distinct_ciphers']}/{c['attack_count']}" if c["attack_count"] else "--" for c in row["cells"]]
        lines.append(f"\\texttt{{{fam}}} & {row['cipher_count']} & " + " & ".join(vals) + " \\\\")
    lines.extend([
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table*}",
        "",
    ])
    return "\n".join(lines)
