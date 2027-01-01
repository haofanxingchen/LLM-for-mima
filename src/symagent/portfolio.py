"""One-Click Cryptographic Portfolio Security Assessment Engine (Wave-49).

Evaluates curated standards portfolios (NIST LWC Finalists, China GM, ZK/STARK Hashes,
Post-Quantum 256-bit, Low-Latency TBC/PAC, AEAD Standards, 3GPP 5G Telecom, CAESAR Finalists)
or any custom list of ciphers across SymAgent's 380 verified symmetric primitives:
  - Live KAT verification pass rate;
  - SOTA attack frontier, remaining security margin %, and lowest-margin risk highlight;
  - Standards backing & post-quantum key/digest readiness classification;
  - Formal solver coverage (24 SPN / 36 KR Stitcher / CipherDAG / Quantum MAXDEPTH);
  - One-click CSV & Overleaf LaTeX booktabs table export.
"""

from __future__ import annotations

import csv
import io
import sqlite3
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from . import dossier, kb, long_horizon
from .db import query, utcnow

CURATED_PORTFOLIOS: Dict[str, Dict[str, Any]] = {
    "nist-lwc-finalists": {
        "id": "nist-lwc-finalists",
        "title": "NIST LWC 决赛与 SP 800-232 轻量密码套件",
        "description": "覆盖 NIST 轻量级密码标准化竞赛全部 10 个决赛算法及 SP 800-232 最终胜出者 Ascon 及其 256-bit/哈希衍生变体。",
        "ciphers": [
            "ascon", "ascon-aead128", "elephant", "gift-cofb", "grain-128aead",
            "isap", "isap-k-128a", "photon-beetle", "romulus", "romulus-h",
            "sparkle", "tinyjambu", "tinyjambu-256", "xoodyak",
        ],
    },
    "china-gm": {
        "id": "china-gm",
        "title": "中国商用密码（国密 SM4 / SM3 / ZUC 全家桶）",
        "description": "覆盖 GB/T 32907 SM4 分组及主流工作模式（GCM/GCM-SIV/CCM/OCB/XTS）、SM3 哈希/HMAC/HKDF 与祖冲之 ZUC-128/256/EIA3。",
        "ciphers": [
            "sm4", "sm4-gcm", "sm4-gcm-siv", "sm4-ccm", "sm4-ocb", "sm4-xts",
            "sm3", "hmac-sm3", "hkdf-sm3", "zuc", "zuc-256", "zuc-eia3",
        ],
    },
    "zk-stark-hashes": {
        "id": "zk-stark-hashes",
        "title": "ZK / STARK / Plonk 算术友好（AO）原语组合",
        "description": "覆盖零知识证明电路核心算术友好哈希与置换（Poseidon/Poseidon2/BabyBear、Anemoi、Rescue-Prime/XLIX、Tip5、Monolith、Griffin、MiMC）。",
        "ciphers": [
            "poseidon", "poseidon2", "poseidon2-babybear", "anemoi",
            "rescue-prime", "rescue-xlix", "tip5", "monolith", "griffin", "mimc", "gmimc",
        ],
    },
    "pqc-256bit": {
        "id": "pqc-256bit",
        "title": "后量子（Post-Quantum）256-bit 与高裕度对称密码组合",
        "description": "面向抗 Grover 量子搜索（NIST Cat 5 / 160–256 bit 密钥与 256-bit 宽分组/哈希）的后量子对称基础设施推荐组合。",
        "ciphers": [
            "aes-gcm-siv-256", "hctr2-256", "aegis-256", "ascon-80pq", "saturnin",
            "snow-vi", "zuc-256", "tinyjambu-256", "vistrutah", "sha3", "blake3",
        ],
    },
    "low-latency-tbc": {
        "id": "low-latency-tbc",
        "title": "超低延迟 TBC / PAC 指针认证与缓存随机化族",
        "description": "覆盖硬件单周期/低门深度内存加密与指针认证代表算法（PRINCE/v2、MANTIS、QARMA/v2、Orthros、BipBip、SCARF、ChiLow、ChiChi）。",
        "ciphers": [
            "prince", "princev2", "mantis", "qarma64", "qarma128", "qarmav2",
            "qarmav2-128", "orthros", "bipbip", "scarf", "chilow", "chichi",
        ],
    },
    "aead-standards": {
        "id": "aead-standards",
        "title": "现代国际 AEAD 标准族（NIST / IETF / CFRG / GM）",
        "description": "覆盖 TLS 1.3、QUIC、存储加密与高速网络场景的核心认证加密标准（GCM、GCM-SIV、SIV、ChaCha20-Poly1305、OCB3、Ascon、AEGIS-128X4、HCTR2）。",
        "ciphers": [
            "aes-gcm", "aes-gcm-siv", "aes-siv", "chacha20-poly1305", "xchacha20-poly1305",
            "ocb3", "ascon-aead128", "aegis-128x4", "sm4-gcm", "hctr2",
        ],
    },
    "5g-telecom": {
        "id": "5g-telecom",
        "title": "3GPP 3G/4G/5G/6G 移动通信安全算法族",
        "description": "覆盖 3GPP 蜂窝空口机密性与完整性保护演进脉络（KASUMI/f9 -> SNOW 3G/UIA2 -> ZUC/EIA3 -> SNOW-V/GCM -> 256-bit SNOW-Vi / ZUC-256）。",
        "ciphers": [
            "snow-3g", "snow-3g-uia2", "snow-v", "snow-v-gcm", "snow-vi",
            "zuc", "zuc-256", "zuc-eia3", "kasumi", "kasumi-f9",
        ],
    },
    "caesar-finalists": {
        "id": "caesar-finalists",
        "title": "CAESAR 认证加密竞赛最终组合与代表决赛算法",
        "description": "对比 CAESAR 最终入选组合（Ascon、ACORN、AEGIS-128、COLM、Deoxys-II、OCB3）与标志性被攻破/鲁棒设计（MORUS、AEZ）。",
        "ciphers": [
            "ascon", "acorn", "aegis-128", "colm", "deoxys-ii", "ocb3", "morus", "aez",
        ],
    },
}


def list_portfolios() -> List[Dict[str, Any]]:
    return [
        {
            "id": p["id"],
            "title": p["title"],
            "description": p["description"],
            "count": len(p["ciphers"]),
            "ciphers": list(p["ciphers"]),
        }
        for p in CURATED_PORTFOLIOS.values()
    ]


def _latex_escape(text: str) -> str:
    s = str(text or "")
    for ch, rep in (
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
    ):
        s = s.replace(ch, rep)
    return s


def _parse_cipher_list(ciphers: Union[str, Iterable[str], None]) -> List[str]:
    if ciphers is None:
        return []
    if isinstance(ciphers, str):
        raw = [x.strip() for x in ciphers.replace("，", ",").replace(";", ",").split(",") if x.strip()]
    else:
        raw = [str(x).strip() for x in ciphers if str(x).strip()]
    seen: set[str] = set()
    out: List[str] = []
    for s in raw:
        key = s.lower()
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def assess_cipher_portfolio(
    conn: sqlite3.Connection,
    *,
    portfolio: Optional[str] = None,
    ciphers: Union[str, Sequence[str], None] = None,
    run_kats: bool = True,
) -> Dict[str, Any]:
    """Run deterministic security & readiness audit across a curated or custom cipher portfolio."""
    t0 = time.perf_counter()
    custom_raw = _parse_cipher_list(ciphers)
    preset_id = str(portfolio or "").strip().lower()

    if custom_raw:
        from . import kb_dispatch as _kbd

        resolved_slugs: List[str] = []
        seen_resolved: set[str] = set()
        for token in custom_raw[:40]:
            tl = token.lower()
            exact = query(conn, "SELECT slug FROM ciphers WHERE slug=?", (tl,))
            if exact:
                sl = str(exact[0]["slug"])
            else:
                res = _kbd.resolve_cipher_slug(conn, token)
                sl = str(res["slug"]) if (res.get("ok") and float(res.get("confidence") or 0) >= 0.85) else tl
            if sl not in seen_resolved:
                seen_resolved.add(sl)
                resolved_slugs.append(sl)
        slugs = resolved_slugs[:40]
        p_id = "custom"
        p_title = f"自定义密码组合安全审计（{len(slugs)} 种算法）"
        p_desc = "基于用户指定的对称密码列表执行实时 KAT 核验、SOTA 攻击前沿、安全裕度与后量子就绪度综合审计。"
    else:
        if not preset_id or preset_id not in CURATED_PORTFOLIOS:
            preset_id = "nist-lwc-finalists"
        pinfo = CURATED_PORTFOLIOS[preset_id]
        slugs = list(pinfo["ciphers"])
        p_id = pinfo["id"]
        p_title = pinfo["title"]
        p_desc = pinfo["description"]

    # Solver availability registries (lazy, zero-cost lookup)
    from . import lifecycle as _lc
    from .analysis import cipher_ir, key_recovery_stitcher, quantum_analyzer, spn_ciphers

    spn_set = set(spn_ciphers.ALL_SPN_SPECS.keys())
    kr_set = set(key_recovery_stitcher.ALL_STITCH_CIPHERS)
    dag_set = set(cipher_ir.list_preset_dags())
    q_set = set(quantum_analyzer.QUANTUM_CIRCUIT_PROFILES.keys())

    items: List[Dict[str, Any]] = []
    missing_slugs: List[str] = []
    margins: List[tuple[float, str]] = []
    kat_total_vectors = 0
    kat_passed_vectors = 0
    kat_passed_ciphers = 0
    total_verified_attacks = 0
    pq_ready_count = 0
    pq_256_count = 0
    standards_backed_count = 0
    critical_risk_ciphers: List[str] = []
    deprecated_ciphers: List[str] = []
    thin_coverage_ciphers: List[str] = []
    solvers_summary = {"spn": 0, "key_recovery": 0, "cipher_dag": 0, "quantum": 0}

    for slug in slugs:
        rows = query(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
        if not rows:
            missing_slugs.append(slug)
            continue
        c = _lc.enrich_cipher_row(dict(rows[0]))
        if c["lifecycle_status"] == "deprecated":
            deprecated_ciphers.append(slug)
        stds = kb.standards_for_cipher(conn, slug, str(c.get("name") or slug))
        if stds:
            standards_backed_count += 1
        fr = long_horizon.get_cipher_attack_frontier(conn, slug)
        atk_row = query(conn, "SELECT COUNT(*) AS n FROM attacks WHERE cipher_slug=? AND verified=1", (slug,))
        atk_count = int(atk_row[0]["n"] or 0) if atk_row else 0
        total_verified_attacks += atk_count
        if atk_count < 2:
            thin_coverage_ciphers.append(slug)

        if run_kats:
            kat = dossier._verify_cipher_kats_live(conn, slug)
        else:
            tv_r = query(conn, "SELECT COUNT(*) AS tot, SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END) AS ok FROM test_vectors WHERE cipher_slug=?", (slug,))
            tot_v = int(tv_r[0]["tot"] or 0) if tv_r else 0
            ok_v = int(tv_r[0]["ok"] or 0) if tv_r else 0
            kat = {"ok": tot_v > 0 and ok_v == tot_v, "total": tot_v, "passed": ok_v, "failed": tot_v - ok_v}

        kat_total_vectors += int(kat.get("total") or 0)
        kat_passed_vectors += int(kat.get("passed") or 0)
        if kat.get("ok"):
            kat_passed_ciphers += 1

        margin = fr.get("security_margin_pct")
        if margin is not None:
            margins.append((float(margin), slug))

        key_bits = int(c.get("key_bits") or 0)
        block_bits = int(c.get("block_bits") or 0)
        fam = str(c.get("family") or "").lower()
        digest_bits = block_bits
        if fam in ("hash", "permutation") and digest_bits <= 0:
            tv_out = query(conn, "SELECT ciphertext_hex FROM test_vectors WHERE cipher_slug=? AND ciphertext_hex IS NOT NULL LIMIT 1", (slug,))
            if tv_out and tv_out[0]["ciphertext_hex"]:
                digest_bits = len(str(tv_out[0]["ciphertext_hex"]).strip()) * 4
        if key_bits >= 256 or (fam in ("hash", "permutation") and digest_bits >= 256):
            pq_grade = "PQ-256"
            pq_ready_count += 1
            pq_256_count += 1
        elif key_bits >= 160:
            pq_grade = "PQ-160+"
            pq_ready_count += 1
        elif key_bits >= 128 or (fam in ("hash", "permutation") and digest_bits >= 128):
            pq_grade = "Classical-128"
        else:
            pq_grade = f"Light-{key_bits or digest_bits}b"

        if margin is None:
            risk_tier = "unknown"
        elif float(margin) < 20.0 or not kat.get("ok"):
            risk_tier = "critical"
            critical_risk_ciphers.append(slug)
        elif float(margin) < 40.0:
            risk_tier = "moderate"
        else:
            risk_tier = "strong"

        has_spn = slug in spn_set
        has_kr = slug in kr_set
        has_dag = any(cand in dag_set for cand in (slug, f"{slug}-qr", f"{slug}-slice", f"{slug}-gfn", f"{slug}-feistel", f"{slug}-step"))
        has_q = any(cand in q_set for cand in (slug, f"{slug}-128", f"{slug}-256", f"{slug}-80", f"{slug}-128-128"))
        if has_spn:
            solvers_summary["spn"] += 1
        if has_kr:
            solvers_summary["key_recovery"] += 1
        if has_dag:
            solvers_summary["cipher_dag"] += 1
        if has_q:
            solvers_summary["quantum"] += 1

        best = fr.get("best_attack") or {}
        items.append({
            "slug": slug,
            "name": str(c.get("name") or slug),
            "family": fam,
            "structure": str(c.get("structure") or ""),
            "lifecycle_status": c["lifecycle_status"],
            "lifecycle_badge": c["lifecycle_badge"],
            "lifecycle_css": c["lifecycle_css"],
            "lifecycle_note": c["lifecycle_note"],
            "year": c.get("year"),
            "block_bits": block_bits or None,
            "key_bits": key_bits or None,
            "rounds": c.get("rounds"),
            "standards_count": len(stds),
            "standard_ids": [str(s.get("standard_id") or s.get("slug") or "") for s in stds[:3]],
            "kat_ok": bool(kat.get("ok")),
            "kat_passed": int(kat.get("passed") or 0),
            "kat_total": int(kat.get("total") or 0),
            "verified_attacks": atk_count,
            "best_rounds_reached": fr.get("best_rounds_reached"),
            "total_rounds": fr.get("total_rounds") or c.get("rounds"),
            "security_margin_pct": margin,
            "best_attack_type": best.get("attack_type") or "",
            "best_model": best.get("model") or "",
            "best_time_log2": best.get("time_log2"),
            "best_source_slug": best.get("source_slug") or "",
            "best_source_year": best.get("year"),
            "pq_grade": pq_grade,
            "risk_tier": risk_tier,
            "solvers": {
                "spn": has_spn,
                "key_recovery": has_kr,
                "cipher_dag": has_dag,
                "quantum": has_q,
            },
        })

    n = len(items)
    avg_margin = round(sum(m for m, _ in margins) / len(margins), 2) if margins else None
    min_pair = min(margins, key=lambda kv: kv[0]) if margins else None
    max_pair = max(margins, key=lambda kv: kv[0]) if margins else None
    kat_pass_rate = round(100.0 * kat_passed_vectors / float(kat_total_vectors), 2) if kat_total_vectors else 0.0

    recs: List[str] = []
    if deprecated_ciphers:
        recs.append(f"⛔ 警告：当前组合包含 {len(deprecated_ciphers)} 个已废弃/存在实用破译的算法（{', '.join(deprecated_ciphers)}），严禁用于新系统部署，请立即替换为现行常用或后量子标准。")
    if min_pair:
        recs.append(f"安全裕度最低算法为 `{min_pair[1]}`（剩余裕度 {min_pair[0]}%），建议点击其安全体检档案（/ciphers/{min_pair[1]}/dossier）核查具体攻击模型（单密钥 vs 相关密钥/Nonce 误用）。")
    if critical_risk_ciphers:
        recs.append(f"检测到 {len(critical_risk_ciphers)} 个低裕度/高风险算法（{', '.join(critical_risk_ciphers)}），生产选型前建议优先迁移至高裕度后量子或 SIV/抗误用替代方案。")
    if n > 0 and pq_ready_count < n:
        recs.append(f"组合内 {pq_ready_count}/{n} 个算法达到 PQ-160+/PQ-256 级别；面向 2030+ 后量子长期机密性场景，建议优先采用 256-bit 密钥变体（如 AES-256-GCM-SIV / Ascon-80pq / TinyJAMBU-256 / SNOW-Vi / ZUC-256）。")
    if not critical_risk_ciphers and n > 0:
        recs.append("当前组合全部算法均通过现场 KAT 逐比特核验且无 <20% 危急安全裕度，可直接导出 Overleaf LaTeX 表格用于论文评估或标准选型附录。")

    return {
        "ok": True,
        "generated_at": utcnow(),
        "portfolio": {
            "id": p_id,
            "title": p_title,
            "description": p_desc,
        },
        "summary": {
            "cipher_count": n,
            "missing_slugs": missing_slugs,
            "kat_passed_ciphers": kat_passed_ciphers,
            "kat_passed_vectors": kat_passed_vectors,
            "kat_total_vectors": kat_total_vectors,
            "kat_pass_rate_pct": kat_pass_rate,
            "avg_security_margin_pct": avg_margin,
            "min_security_margin_pct": min_pair[0] if min_pair else None,
            "min_security_margin_cipher": min_pair[1] if min_pair else None,
            "max_security_margin_pct": max_pair[0] if max_pair else None,
            "max_security_margin_cipher": max_pair[1] if max_pair else None,
            "total_verified_attacks": total_verified_attacks,
            "standards_backed_count": standards_backed_count,
            "pq_ready_count": pq_ready_count,
            "pq_256_count": pq_256_count,
            "critical_risk_ciphers": critical_risk_ciphers,
            "deprecated_ciphers": deprecated_ciphers,
            "thin_coverage_ciphers": thin_coverage_ciphers,
            "solvers_summary": solvers_summary,
        },
        "items": items,
        "recommendations": recs,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "slug", "name", "family", "block_bits", "key_bits", "rounds",
        "kat_passed", "kat_total", "verified_attacks",
        "best_rounds_reached", "total_rounds", "security_margin_pct",
        "best_attack_type", "best_model", "best_time_log2", "pq_grade", "risk_tier",
    ])
    for it in report.get("items") or []:
        writer.writerow([
            it["slug"], it["name"], it["family"], it["block_bits"] or "", it["key_bits"] or "", it["rounds"] or "",
            it["kat_passed"], it["kat_total"], it["verified_attacks"],
            it["best_rounds_reached"] or "", it["total_rounds"] or "",
            it["security_margin_pct"] if it["security_margin_pct"] is not None else "",
            it["best_attack_type"], it["best_model"],
            it["best_time_log2"] if it["best_time_log2"] is not None else "",
            it["pq_grade"], it["risk_tier"],
        ])
    return buf.getvalue()


def to_latex_table(report: Dict[str, Any]) -> str:
    p = report.get("portfolio") or {}
    s = report.get("summary") or {}
    title = _latex_escape(p.get("title") or "SymAgent Portfolio Security Audit")
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\scriptsize",
        rf"\caption{{SymAgent Portfolio Security Audit: {title} ({s.get('cipher_count', 0)} ciphers, avg margin {s.get('avg_security_margin_pct', '-')}\%, KAT {s.get('kat_pass_rate_pct', 0)}\%).}}",
        rf"\label{{tab:portfolio-{p.get('id', 'custom')}}}",
        r"\begin{tabular}{llrrcccl}",
        r"\toprule",
        r"\textbf{Cipher} & \textbf{Family} & \textbf{Blk/Key} & \textbf{KAT} & \textbf{SOTA Rds} & \textbf{Margin} & \textbf{PQ} & \textbf{Best Attack (Model)} \\",
        r"\midrule",
    ]
    for it in report.get("items") or []:
        blk_key = f"{it['block_bits'] or '-'}/{it['key_bits'] or '-'}"
        kat_str = f"{it['kat_passed']}/{it['kat_total']}"
        rds = f"{it['best_rounds_reached'] or '-'}/{it['total_rounds'] or '-'}"
        m_str = f"{it['security_margin_pct']}\\%" if it["security_margin_pct"] is not None else "--"
        atk_str = _latex_escape(f"{it['best_attack_type'] or '-'} ({it['best_model'] or '-'})")
        lines.append(
            f"{_latex_escape(it['name'])} & {_latex_escape(it['family'])} & {blk_key} & {kat_str} & {rds} & {m_str} & {_latex_escape(it['pq_grade'])} & {atk_str} \\\\"
        )
    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])
    return "\n".join(lines) + "\n"
