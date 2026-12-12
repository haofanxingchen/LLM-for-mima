"""Cross-domain research hypothesis generator.

The goal is not to claim novelty automatically.  It proposes transferable
attack ideas (especially hash -> symmetric) and checks the local KB for prior
coverage.  A human/agent still has to read the latest papers and verify.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from . import literature
from .ciphers import supported
from .db import init_db, query


@dataclass(frozen=True)
class Idea:
    slug: str
    name: str
    source: str
    technique: str
    structures: tuple[str, ...]
    attack_type: str
    description: str
    terms: tuple[str, ...]


@dataclass(frozen=True)
class Target:
    slug: str
    name: str
    structure: str
    terms: tuple[str, ...]


IDEAS: List[Idea] = [
    Idea(
        "hash-differential-collision",
        "Hash differential-collision trail",
        "hash",
        "differential collision",
        ("SPN", "ARX", "Feistel"),
        "differential",
        "把 MD5/SHA 系列的消息差分/碰撞 trail 思路迁移到分组密码的差分特征与聚类。",
        ("differential", "collision", "trail", "message"),
    ),
    Idea(
        "hash-linear-correlation",
        "Hash linear/correlation trail",
        "hash",
        "linear correlation",
        ("SPN", "ARX", "Feistel"),
        "linear",
        "把 hash 的线性逼近/相关度传播思路迁移到分组密码线性特征与线性壳。",
        ("linear", "correlation", "mask", "approximation"),
    ),
    Idea(
        "differential-characteristic",
        "Differential characteristic",
        "block",
        "differential characteristic",
        ("SPN", "ARX", "Feistel"),
        "differential",
        "在单个目标上搜索 reduced-round 差分特征，作为聚类/密钥恢复之前的可复核基线。",
        ("differential", "characteristic", "trail", "weight"),
    ),
    Idea(
        "differential-clustering",
        "Differential trail clustering",
        "block",
        "differential clustering",
        ("SPN", "ARX"),
        "differential",
        "把单条最优差分特征扩展为多条 trail 的聚类/hull 估计，观察 best-trail 与 hull 的差距。",
        ("differential", "clustering", "hull", "multiple differential"),
    ),
    Idea(
        "linear-clustering",
        "Linear trail clustering",
        "block",
        "linear clustering",
        ("SPN", "ARX"),
        "linear",
        "把单条最优线性特征扩展为多条 trail 的相关性聚类，比较单特征与 hull。",
        ("linear", "clustering", "hull", "correlation"),
    ),
    Idea(
        "differential-linear",
        "Differential-linear combination",
        "block",
        "differential-linear",
        ("SPN", "ARX", "Feistel"),
        "differential-linear",
        "把差分区分器与线性区分器组合，探索 differential-linear 区分器。",
        ("differential-linear", "differential", "linear", "middle part"),
    ),
    Idea(
        "hash-rebound",
        "Rebound attack from hash compression",
        "hash",
        "rebound",
        ("SPN",),
        "rebound",
        "把 rebound 的 inbound/outbound 拆分用于 AES-like SPN 的差分区分器。",
        ("rebound", "inbound", "outbound", "AES"),
    ),
    Idea(
        "hash-mitm-preimage",
        "Meet-in-the-middle preimage",
        "hash",
        "meet-in-the-middle",
        ("Feistel", "ARX"),
        "mitm",
        "把 hash 原像的 MITM 分层思想迁移到 Feistel/ARX 的密钥恢复或中间状态匹配。",
        ("meet-in-the-middle", "preimage", "MITM"),
    ),
    Idea(
        "hash-sponge-collision",
        "Sponge state collision",
        "hash",
        "sponge collision",
        ("sponge/permutation",),
        "collision",
        "把 sponge 内部状态碰撞/吸收-挤出分析迁移到 Ascon/SHA-3 类置换。",
        ("sponge", "state", "collision", "permutation"),
    ),
    Idea(
        "hash-rotational",
        "Rotational cryptanalysis from hash",
        "hash",
        "rotational",
        ("ARX",),
        "rotational",
        "把 ARX hash 的旋转/旋转-XOR 分析迁移到 SPECK/SIMON/SipHash 类结构。",
        ("rotational", "rotation", "ARX"),
    ),
    Idea(
        "hash-algebraic-sat",
        "Algebraic/SAT collision",
        "hash",
        "algebraic SAT",
        ("SPN", "ARX", "Feistel"),
        "sat",
        "把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。",
        ("algebraic", "SAT", "CNF", "collision"),
    ),
    Idea(
        "block-boomerang-hash",
        "Boomerang from block cipher to hash",
        "block",
        "boomerang",
        ("hash",),
        "boomerang",
        "把分组密码的回旋镖/矩形区分器迁移到 hash 压缩函数。",
        ("boomerang", "rectangle", "compression"),
    ),
    Idea(
        "block-integral-hash",
        "Integral/division property to hash",
        "block",
        "integral/division",
        ("hash",),
        "integral",
        "把积分/可分性区分器迁移到 sponge/Merkle-Damgård hash。",
        ("integral", "division property", "sponge"),
    ),
]

TARGETS: List[Target] = [
    Target("present", "PRESENT", "SPN", ("present",)),
    Target("gift", "GIFT-64", "SPN", ("gift",)),
    Target("skinny", "SKINNY", "SPN", ("skinny",)),
    Target("speck", "SPECK", "ARX", ("speck",)),
    Target("simon", "SIMON", "Feistel", ("simon",)),
    Target("sm4", "SM4", "SPN", ("sm4",)),
    Target("ascon", "Ascon", "sponge/permutation", ("ascon",)),
    Target("sha3", "SHA-3", "sponge/permutation", ("sha3", "keccak")),
    Target("md5", "MD5", "hash", ("md5",)),
]


def _existing_attack_types(conn, cipher_slug: str) -> set[str]:
    return {
        str(r["attack_type"])
        for r in query(conn, "SELECT DISTINCT attack_type FROM attacks WHERE cipher_slug=?", (cipher_slug,))
        if r["attack_type"]
    }


def _recent_hits(conn, idea: Idea, target: Target, since: str = "2025-01-01") -> List[Dict[str, Any]]:
    rows = query(
        conn,
        "SELECT title,abstract,year,url,venue FROM papers WHERE year>=?",
        (int(since[:4]) if since[:4].isdigit() else 2025,),
    )
    target_terms = [t.lower() for t in target.terms]
    idea_terms = [t.lower() for t in idea.terms]
    hits = []
    for row in rows:
        text = " ".join(str(row[k] or "") for k in ("title", "abstract")).lower()
        if any(t in text for t in target_terms) and any(t in text for t in idea_terms):
            hits.append(dict(row))
    return hits


def _pilot(idea: Idea, target: Target) -> Optional[Dict[str, Any]]:
    if idea.slug == "differential-characteristic":
        direct = {
            "present": ("present", "cpsat", 6, 60.0),
            "gift": ("gift", "cpsat", 6, 60.0),
            "simon": ("simon", "cpsat", 8, 60.0),
            "sm4": ("sm4", "cpsat", 4, 60.0),
            "speck": ("speck", "arx-dp-beam", 5, 60.0),
            "rectangle": ("rectangle", "cpsat", 6, 60.0),
            "skinny": ("skinny", "cpsat", 5, 60.0),
            "led": ("led", "cpsat", 4, 60.0),
            "midori": ("midori", "cpsat", 4, 60.0),
            "twine": ("twine", "cpsat", 6, 60.0),
            "lblock": ("lblock", "cpsat", 5, 60.0),
            "warp": ("warp", "cpsat", 4, 60.0),
            "piccolo": ("piccolo", "ddt-beam", 2, 60.0),
            "lea": ("lea", "arx-dp-beam", 4, 60.0),
            "cham": ("cham", "arx-dp-beam", 4, 60.0),
            "sparx": ("sparx", "arx-dp-beam", 4, 60.0),
            "aes": ("aes", "cpsat-active", 4, 60.0),
        }.get(target.slug)
        if direct:
            cipher, engine, rounds, timeout = direct
            return {
                "cipher": cipher,
                "method": "differential",
                "engine": engine,
                "max_rounds": rounds,
                "timeout": timeout,
                "proxy": False,
                "note": f"直接跑 {target.name} 的 reduced-round 差分特征基线。",
            }
    # Other cross-domain hypotheses use a proxy pilot, explicitly marked.
    if target.slug == "gift" and idea.slug == "differential-clustering":
        return {
            "kind": "hull", "cipher": "gift", "rounds": 4, "max_trails": 3, "timeout": 60.0,
            "proxy": False, "note": "直接跑 GIFT 差分 trail 聚类下界。",
        }
    if target.slug == "gift" and idea.slug == "linear-clustering":
        return {
            "kind": "linear_hull", "cipher": "gift", "rounds": 4, "max_trails": 3, "timeout": 60.0,
            "proxy": False, "note": "直接跑 GIFT 线性 trail 聚类下界。",
        }
    if target.slug == "gift":
        return {
            "cipher": "gift", "method": "differential", "engine": "cpsat", "max_rounds": 4,
            "proxy": True, "note": "proxy：只验证 GIFT 差分搜索能力，不验证该迁移假设本身。",
        }
    if target.slug == "present" and idea.slug == "differential-clustering":
        return {
            "kind": "hull", "cipher": "present", "rounds": 4, "max_trails": 4, "timeout": 60.0,
            "proxy": False, "note": "直接跑 PRESENT 差分 trail 聚类下界。",
        }
    if target.slug == "present" and idea.slug == "linear-clustering":
        return {
            "kind": "linear_hull", "cipher": "present", "rounds": 5, "max_trails": 3, "timeout": 60.0,
            "proxy": False, "note": "直接跑 PRESENT 线性 trail 聚类下界。",
        }
    if target.slug == "simon" and idea.slug == "differential-clustering":
        return {
            "kind": "hull", "cipher": "simon", "rounds": 8, "max_trails": 4, "timeout": 60.0,
            "proxy": False, "note": "直接跑 SIMON active-AND 差分 trail 聚类下界。",
        }
    if target.slug == "present":
        return {
            "cipher": "present", "method": "differential", "engine": "cpsat", "max_rounds": 5,
            "proxy": True, "note": "proxy：只验证 PRESENT 上的差分搜索能力，不验证该迁移假设本身。",
        }
    if target.slug == "speck":
        return {
            "cipher": "speck", "method": "differential", "engine": "arx-dp-beam", "max_rounds": 5,
            "proxy": True, "note": "proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。",
        }
    if target.slug == "simon":
        return {
            "cipher": "simon", "method": "differential", "engine": "cpsat", "max_rounds": 6,
            "proxy": True, "note": "proxy：只验证 SIMON 上的 active-AND 差分特征搜索，不验证该迁移假设本身。",
        }
    return None


def generate(conn, since: str = "2025-01-01", limit: int = 20) -> List[Dict[str, Any]]:
    impls = set(supported())
    hypotheses: List[Dict[str, Any]] = []
    for idea in IDEAS:
        for target in TARGETS:
            structure_ok = target.structure in idea.structures
            if not structure_ok:
                continue
            existing = _existing_attack_types(conn, target.slug)
            kb_gap = idea.attack_type not in existing
            hits = _recent_hits(conn, idea, target, since)
            capability = 3 if target.slug in impls else (1 if target.structure == "hash" else 0)
            pilot = _pilot(idea, target)
            direct_bonus = 4 if pilot and not pilot.get("proxy") else 0
            score = (
                capability
                + (3 if kb_gap else 0)
                + 2
                + (1 if idea.source == "hash" and target.structure != "hash" else 0)
                + direct_bonus
                - min(len(hits), 5) * 0.5
            )
            hypotheses.append(
                {
                    "idea": idea,
                    "target": target,
                    "title": f"{idea.name} → {target.name}",
                    "attack_type": idea.attack_type,
                    "kb_gap": kb_gap,
                    "recent_hits": hits[:3],
                    "recent_count": len(hits),
                    "score": round(score, 2),
                    "pilot": pilot,
                }
            )
    hypotheses.sort(key=lambda h: h["score"], reverse=True)
    return hypotheses[:limit]


def live_check(hypotheses: List[Dict[str, Any]], since: str = "2025-01-01", limit: int = 5) -> None:
    """Attach a lightweight live novelty-risk check to each hypothesis."""
    for h in hypotheses:
        q = f"{h['idea'].technique} {h['target'].name} cryptanalysis"
        try:
            entries = literature.search_openalex(q, limit=limit, since=since)
        except Exception as exc:
            h["live_error"] = str(exc)
            h["live_hits"] = []
            continue
        entries = [e for e in entries if literature._looks_crypto(e)]
        entries = literature._query_relevance(entries, q)
        h["live_hits"] = entries[:3]
        h["live_count"] = len(entries)
        # More recent hits means higher duplication risk.
        if len(entries) >= 3:
            h["novelty_risk"] = "high"
        elif entries:
            h["novelty_risk"] = "medium"
        else:
            h["novelty_risk"] = "low"
            h["score"] = round(h["score"] + 1.0, 2)


def to_markdown(hypotheses: List[Dict[str, Any]], since: str, live: bool) -> str:
    lines: List[str] = []
    lines.append("# 自主探索候选：跨方向迁移")
    lines.append("")
    lines.append(f"- since: `{since}`")
    lines.append(f"- live check: `{live}`")
    lines.append("- 目标：提出“可以尝试什么”，不是自动宣称新颖。")
    lines.append("")
    lines.append("> 这些是 KB + 近期文献支持的候选假设。正式开题前仍需读全文；`novelty_risk` 只是启发式。")
    lines.append("")
    lines.append("| 分数 | 假设 | 类型 | KB 空白 | 近期命中 | 新鲜度风险 | Pilot |")
    lines.append("| ---: | --- | --- | --- | ---: | --- | --- |")
    for h in hypotheses:
        pilot = "-"
        if h.get("pilot"):
            p = h["pilot"]
            if p.get("kind") == "hull":
                pilot = f"`{p['cipher']}/hull`"
            else:
                pilot = f"`{p['cipher']}/{p.get('method', '-')}`"
        lines.append(
            f"| {h['score']} | {h['title']} | {h['attack_type']} | "
            f"{'yes' if h['kb_gap'] else 'no'} | {h.get('recent_count', 0)} | "
            f"{h.get('novelty_risk', 'n/a')} | {pilot} |"
        )
    lines.append("")
    for h in hypotheses:
        lines.append(f"## {h['title']}")
        lines.append("")
        lines.append(h["idea"].description)
        lines.append("")
        lines.append(f"- 目标结构：{h['target'].structure}")
        lines.append(f"- KB 中该攻击类型：{'未记录' if h['kb_gap'] else '已有记录'}")
        lines.append(f"- 近期文献命中（本地 KB）：{h.get('recent_count', 0)}")
        if h.get("recent_hits"):
            for r in h["recent_hits"]:
                lines.append(f"  - {r.get('year')} {r.get('title')}")
        if h.get("live_hits"):
            lines.append(f"- 在线 OpenAlex 风险检查：{h.get('novelty_risk')}（{h.get('live_count', 0)} 条）")
            for r in h["live_hits"]:
                lines.append(f"  - {r.get('year')} {r.get('title')} ({r.get('url')})")
        if h.get("pilot"):
            p = h["pilot"]
            kind = "proxy pilot" if p.get("proxy") else "pilot"
            if p.get("kind") in ("hull", "linear_hull"):
                method = "linear" if p.get("kind") == "linear_hull" else "differential"
                lines.append(
                    f"- 可跑 {kind}：`symagent hull --cipher {p['cipher']} --method {method} "
                    f"--rounds {p['rounds']} --max-trails {p['max_trails']}`"
                )
            else:
                lines.append(
                    f"- 可跑 {kind}：`symagent research --cipher {p['cipher']} --method {p['method']} "
                    f"--engine {p['engine']} --max-rounds {p['max_rounds']}`"
                )
            if p.get("note"):
                lines.append(f"  - {p['note']}")
        if h.get("pilot_result"):
            r = h["pilot_result"]
            best = r.get("best") or {}
            if r.get("kind") in ("hull", "linear_hull"):
                label = "linear hull" if r.get("kind") == "linear_hull" else "hull"
                lines.append(
                    f"- pilot 结果：{label} {best.get('rounds')} 轮 "
                    f"best=2^{best.get('probability_log2')} "
                    f"lower=2^{best.get('lower_bound_log2')} "
                    f"gap={best.get('gap_log2')}"
                )
            else:
                lines.append(
                    f"- pilot 结果：`{r.get('experiment')}` status={r.get('status')} "
                    f"best_round={best.get('rounds')} value={best.get('probability_log2')} "
                    f"report={r.get('report_path')}"
                )
        lines.append("")
    return "\n".join(lines) + "\n"
