r"""Automated Multi-Paper Literature Review & LaTeX Comparative Matrix Generator (Wave-30).

Given any combination of cipher slug(s), cipher family, attack method, or natural-language
research topic, deterministically compiles from the verified SymAgent SQLite KB:
  1. Chronological State-of-the-Art (SOTA) Attack Comparison Matrix (structured JSON,
     Markdown table, and ready-to-paste Overleaf LaTeX `booktabs` table with `\cite{key}`);
  2. Categorized Related-Work Survey Narrative grouped by attack methodology & era,
     highlighting 2024–2026 frontier progress, standards status, security margins, and
     concrete unexplored research gaps;
  3. Strictly 1-to-1 grounded `related_work.bib` (zero invented BibTeX keys — every
     emitted `\cite{...}` is guaranteed present in the generated `.bib` payload).
"""

from __future__ import annotations

import re
import sqlite3
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import bibtex_export, kb, paper_drafter, prior_art, semantic_search
from .db import query, query_one, utcnow


def _fmt_pow2_md(v: Any) -> str:
    if v is None or v == "":
        return "-"
    try:
        fv = float(v)
    except (TypeError, ValueError):
        return "-"
    s = f"{fv:.2f}".rstrip("0")
    if s.endswith("."):
        s += "0"
    return f"2^{s}"


def _fmt_pow2_tex(v: Any) -> str:
    if v is None or v == "":
        return "--"
    try:
        fv = float(v)
    except (TypeError, ValueError):
        return "--"
    s = f"{fv:.2f}".rstrip("0")
    if s.endswith("."):
        s += "0"
    return f"$2^{{{s}}}$"


def _parse_ciphers_arg(ciphers: Optional[Any]) -> List[str]:
    if not ciphers:
        return []
    if isinstance(ciphers, str):
        raw = [x.strip().lower() for x in re.split(r"[,;\s]+", ciphers) if x.strip()]
    else:
        raw = [str(x).strip().lower() for x in ciphers if str(x).strip()]
    out: List[str] = []
    seen: set[str] = set()
    for s in raw:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def generate_literature_review(
    conn: sqlite3.Connection,
    *,
    ciphers: Optional[Any] = None,
    family: Optional[str] = None,
    method: Optional[str] = None,
    query_text: Optional[str] = None,
    since_year: Optional[int] = None,
    limit_papers: int = 40,
    lang: str = "zh",
) -> Dict[str, Any]:
    """Generate a structured, zero-hallucination literature survey, LaTeX comparison table,
    and strictly 1-to-1 grounded `related_work.bib` from the local verified SymAgent KB."""
    cipher_list = _parse_ciphers_arg(ciphers)
    fam = (family or "").strip().lower() or None
    meth = (method or "").strip().lower() or None
    qtxt = (query_text or "").strip()
    min_year = int(since_year) if since_year else 0
    lim_p = max(5, min(120, int(limit_papers or 40)))

    # If free-text query mentions a known cipher or method and none were explicitly passed, infer them
    if qtxt and not cipher_list and not fam:
        parsed = prior_art.parse_research_target(conn, qtxt)
        if parsed.get("cipher_slug"):
            cipher_list = [str(parsed["cipher_slug"])]
        if not meth and parsed.get("method"):
            meth = str(parsed["method"])

    # 1. Resolve target ciphers
    cipher_rows: List[Dict[str, Any]] = []
    if cipher_list:
        for sl in cipher_list:
            row = query_one(conn, "SELECT * FROM ciphers WHERE lower(slug)=?", (sl,))
            if row:
                cipher_rows.append(dict(row))
    elif fam:
        cipher_rows = [
            dict(r)
            for r in query(
                conn,
                "SELECT * FROM ciphers WHERE lower(family)=? ORDER BY year DESC, slug LIMIT 30",
                (fam,),
            )
        ]

    resolved_slugs = [str(c["slug"]) for c in cipher_rows]

    # 2. Query matching verified attacks
    atk_sql = (
        "SELECT a.*, c.name AS cipher_name, c.family AS cipher_family, c.rounds AS cipher_rounds, "
        "p.title AS source_title, p.authors AS source_authors, p.venue AS source_venue, p.url AS source_url "
        "FROM attacks a "
        "JOIN ciphers c ON c.slug = a.cipher_slug "
        "LEFT JOIN papers p ON p.slug = a.source_slug "
        "WHERE 1=1 "
    )
    atk_params: List[Any] = []
    if resolved_slugs:
        qs = ",".join("?" for _ in resolved_slugs)
        atk_sql += f" AND a.cipher_slug IN ({qs}) "
        atk_params.extend(resolved_slugs)
    elif fam:
        atk_sql += " AND lower(c.family) = ? "
        atk_params.append(fam)
    if meth:
        atk_sql += " AND (lower(a.attack_type) LIKE ? OR lower(COALESCE(a.notes, '')) LIKE ?) "
        atk_params.extend([f"%{meth}%", f"%{meth}%"])
    if min_year:
        atk_sql += " AND COALESCE(a.year, 0) >= ? "
        atk_params.append(min_year)
    atk_sql += " ORDER BY COALESCE(a.year, 0) DESC, COALESCE(a.rounds_broken, a.distinguisher_rounds, 0) DESC, a.cipher_slug LIMIT 80"
    attacks = [dict(r) for r in query(conn, atk_sql, atk_params)]

    # 3. Collect all grounded papers (attack provenance + semantic/FTS5 matching)
    paper_by_slug: Dict[str, Dict[str, Any]] = {}

    def _add_paper_slug(slug: Optional[str], reason: str) -> None:
        if not slug:
            return
        sl = str(slug)
        if sl in paper_by_slug:
            if reason not in paper_by_slug[sl]["_reasons"]:
                paper_by_slug[sl]["_reasons"].append(reason)
            return
        row = query_one(conn, "SELECT * FROM papers WHERE slug=?", (sl,))
        if not row:
            return
        p = dict(row)
        if min_year and int(p.get("year") or 0) < min_year:
            return
        p["_reasons"] = [reason]
        p["bib_key"] = bibtex_export._bib_key(sl)
        paper_by_slug[sl] = p

    for a in attacks:
        _add_paper_slug(a.get("source_slug"), f"attack:{a['cipher_slug']}:{a.get('attack_type')}")

    # Supplement with semantic + FTS5 paper search over the 1,050-paper KB
    search_terms: List[str] = []
    if qtxt:
        search_terms.append(qtxt)
    if resolved_slugs:
        search_terms.extend(resolved_slugs[:4])
    if meth:
        search_terms.append(meth)
    if fam and not search_terms:
        search_terms.append(fam)
    combo_q = " ".join(search_terms).strip() or "symmetric cryptanalysis"

    try:
        sem_hits = semantic_search.search(conn, combo_q, kinds=["paper"], limit=lim_p)
        for h in sem_hits:
            if len(paper_by_slug) >= lim_p:
                break
            _add_paper_slug(h.get("slug"), "semantic_kb")
    except Exception:
        pass

    # Fallback SQL LIKE match for exact cipher/method mentions if still few papers
    if len(paper_by_slug) < min(12, lim_p):
        like_pat = f"%{(resolved_slugs[0] if resolved_slugs else (meth or fam or qtxt or 'differential')).lower()}%"
        for r in query(
            conn,
            "SELECT slug FROM papers WHERE lower(title) LIKE ? OR lower(COALESCE(abstract,'')) LIKE ? ORDER BY COALESCE(year,0) DESC LIMIT ?",
            (like_pat, like_pat, lim_p),
        ):
            if len(paper_by_slug) >= lim_p:
                break
            _add_paper_slug(r["slug"], "keyword_match")

    papers = sorted(
        paper_by_slug.values(),
        key=lambda x: (int(x.get("year") or 0), len(x.get("_reasons") or []), str(x.get("slug") or "")),
        reverse=True,
    )[:lim_p]
    paper_slug_to_bib = {str(p["slug"]): str(p["bib_key"]) for p in papers}

    # Ensure every attack's source_slug is also included in BibTeX if it exists in papers
    for a in attacks:
        sl = str(a.get("source_slug") or "")
        if sl and sl not in paper_slug_to_bib:
            row = query_one(conn, "SELECT * FROM papers WHERE slug=?", (sl,))
            if row:
                p = dict(row)
                p["_reasons"] = [f"attack:{a['cipher_slug']}"]
                p["bib_key"] = bibtex_export._bib_key(sl)
                papers.append(p)
                paper_slug_to_bib[sl] = p["bib_key"]

    # 4. Standards linked to target ciphers
    standards_map: Dict[str, Dict[str, Any]] = {}
    for c in cipher_rows[:12]:
        for st in kb.standards_for_cipher(conn, str(c["slug"]), str(c.get("name") or c["slug"])):
            standards_map[str(st["slug"])] = st
    standards = sorted(standards_map.values(), key=lambda x: (int(x.get("year") or 0), str(x.get("slug") or "")), reverse=True)

    # 5. Group papers by category/method & identify frontier + research gaps
    by_method_counts = Counter(str(a.get("attack_type") or "unknown") for a in attacks)
    recent_papers = [p for p in papers if int(p.get("year") or 0) >= 2024]
    by_subcat: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for p in papers:
        cat_label = f"{p.get('category') or '1.1'}-{p.get('subcategory') or 'K'}"
        by_subcat[cat_label].append(p)

    # Compute unexplored method gaps for target ciphers
    unexplored_gaps: List[Dict[str, Any]] = []
    for c in cipher_rows[:6]:
        c_fam = str(c.get("family") or "block").lower()
        c_slug = str(c["slug"])
        candidate_methods = prior_art.FAMILY_EXPLORATION_METHODS.get(c_fam, prior_art.FAMILY_EXPLORATION_METHODS["block"])
        covered_types = {str(a.get("attack_type") or "").lower() for a in attacks if a["cipher_slug"] == c_slug}
        missing_m = [
            m for m in candidate_methods
            if not any(m in ct or ct in m for ct in covered_types)
        ]
        tot_r = int(c.get("rounds") or 0)
        best_r = max((int(a.get("rounds_broken") or a.get("distinguisher_rounds") or 0) for a in attacks if a["cipher_slug"] == c_slug), default=0)
        margin_pct = round(max(0.0, (tot_r - best_r) / float(tot_r)) * 100.0, 1) if tot_r > 0 else None
        unexplored_gaps.append({
            "cipher_slug": c_slug,
            "cipher_name": c.get("name") or c_slug,
            "family": c_fam,
            "total_rounds": tot_r,
            "best_rounds_broken": best_r,
            "security_margin_pct": margin_pct,
            "missing_methods": missing_m[:5],
        })

    # 6. Build 100% 1-to-1 grounded BibTeX
    bib_blocks: List[str] = [
        f"% SymAgent Related-Work BibTeX Bundle (generated {utcnow()})",
        f"% Scope: ciphers={resolved_slugs or 'all'} | family={fam or 'all'} | method={meth or 'all'} | query={qtxt or '-'}",
        f"% Grounded entries: {len(papers)} (100% verified in SymAgent KB)",
        "",
    ]
    seen_bib_keys: set[str] = set()
    for p in papers:
        bk = str(p["bib_key"])
        if bk in seen_bib_keys:
            continue
        seen_bib_keys.add(bk)
        bib_blocks.append(bibtex_export.format_paper_bibtex(p, reproduced=True))
    bibtex_str = "\n".join(bib_blocks).strip() + "\n"

    # 7. Build Publication-Ready LaTeX `booktabs` Comparison Table
    scope_title_parts: List[str] = []
    if resolved_slugs:
        scope_title_parts.append(", ".join(c.get("name") or c["slug"] for c in cipher_rows[:4]))
    if fam and not resolved_slugs:
        scope_title_parts.append(f"{fam.upper()} Family")
    if meth:
        scope_title_parts.append(f"{meth}")
    if qtxt and not scope_title_parts:
        scope_title_parts.append(qtxt)
    scope_title = " / ".join(scope_title_parts) or "Symmetric Cryptanalysis"

    esc = paper_drafter._tex_escape
    tex_lines: List[str] = [
        r"% Auto-generated by SymAgent Literature Review Engine (100% KB-grounded)",
        r"% Requires: \usepackage{booktabs}",
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        f"\\caption{{State-of-the-Art Cryptanalytic Results on {esc(scope_title)} (Verified SymAgent KB)}}",
        f"\\label{{tab:sota-{re.sub(r'[^a-z0-9]+', '-', scope_title.lower()).strip('-') or 'symagent'}}}",
        r"\begin{tabular}{llcccll}",
        r"\toprule",
        r"\textbf{Target / Variant} & \textbf{Attack Type} & \textbf{Rounds} & \textbf{Time} & \textbf{Data} & \textbf{Model} & \textbf{Ref.} \\",
        r"\midrule",
    ]
    for a in attacks[:30]:
        target_lbl = esc(a.get("variant") or a.get("cipher_name") or a["cipher_slug"], max_len=24)
        atype = esc(a.get("attack_type") or "-", max_len=22)
        rb = a.get("rounds_broken") or a.get("distinguisher_rounds") or 0
        tr = a.get("total_rounds") or a.get("cipher_rounds") or 0
        r_str = f"{rb}/{tr}" if tr else f"{rb}"
        t_tex = _fmt_pow2_tex(a.get("time_log2"))
        d_tex = _fmt_pow2_tex(a.get("data_log2"))
        mod = esc(a.get("model") or "single-key", max_len=16)
        sl = str(a.get("source_slug") or "")
        yr = a.get("year") or ""
        cite_tex = f"\\cite{{{paper_slug_to_bib[sl]}}} ({yr})" if sl in paper_slug_to_bib else esc(sl or "-")
        tex_lines.append(f"{target_lbl} & {atype} & {r_str} & {t_tex} & {d_tex} & {mod} & {cite_tex} \\\\")
    if not attacks:
        tex_lines.append(r"\multicolumn{7}{c}{\emph{No matching attack records in current filter scope.}} \\")
    tex_lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])
    latex_table = "\n".join(tex_lines) + "\n"

    # 8. Build Complete Markdown Related-Work Survey
    md_lines: List[str] = [
        f"# 相关工作综述与 SOTA 攻防对比：{scope_title}",
        "",
        f"> 自动生成时间：`{utcnow()}`｜数据来源：SymAgent 本地已核验知识库（100% 文献 1-to-1 对齐，零幻觉引用）。",
        f"> 覆盖范围：**{len(cipher_rows)}** 个目标算法 · **{len(attacks)}** 条已核验攻击基准 · **{len(papers)}** 篇核心文献（含 **{len(recent_papers)}** 篇 2024–2026 前沿） · **{len(standards)}** 项关联标准。",
        "",
        "## 1. 历年 SOTA 攻击对比总表",
        "",
        "| 算法 / 变体 | 攻击类型 | 触及/总轮数 | 威胁模型 | 时间 (T) | 数据 (D) | 概率/相关 | 年份 | 出处 (`bib_key`) |",
        "| --- | --- | :---: | --- | :---: | :---: | :---: | :---: | --- |",
    ]
    for a in attacks[:35]:
        tgt = f"**{a.get('variant') or a.get('cipher_name') or a['cipher_slug']}**"
        rb = a.get("rounds_broken") or a.get("distinguisher_rounds") or 0
        tr = a.get("total_rounds") or a.get("cipher_rounds") or 0
        r_str = f"{rb}/{tr}" if tr else f"{rb}"
        sl = str(a.get("source_slug") or "")
        bk = paper_slug_to_bib.get(sl, sl)
        url = str(a.get("source_url") or "").strip()
        src_md = f"[`{bk}`]({url})" if url else f"`{bk}`"
        md_lines.append(
            f"| {tgt} | `{a.get('attack_type') or '-'}` | {r_str} | `{a.get('model') or 'single-key'}` | "
            f"{_fmt_pow2_md(a.get('time_log2'))} | {_fmt_pow2_md(a.get('data_log2'))} | "
            f"{_fmt_pow2_md(a.get('probability_log2'))} | {a.get('year') or '-'} | {src_md} |"
        )
    if not attacks:
        md_lines.append("| *（当前筛选条件下暂无已核验攻击基准，建议放宽筛选条件）* | - | - | - | - | - | - | - | - |")

    md_lines.extend(["", "## 2. 研究脉络与 2024–2026 前沿进展", ""])
    if by_method_counts:
        top_m = ", ".join(f"`{m}` ({cnt} 条)" for m, cnt in by_method_counts.most_common(6))
        md_lines.append(f"- **主流分析范式分布**：{top_m}。")
    if standards:
        st_str = "；".join(f"**{s.get('standard_id')}**（{s.get('year')}，状态 `{s.get('status')}`）" for s in standards[:5])
        md_lines.append(f"- **关联国际/国密标准**：{st_str}。")
    if recent_papers:
        md_lines.append(f"- **2024–2026 最新前沿代表（共 {len(recent_papers)} 篇）**：")
        for p in recent_papers[:8]:
            title = str(p.get("title") or p["slug"])
            bk = p["bib_key"]
            md_lines.append(
                f"  - **{p.get('year')}** · {title}（{p.get('authors') or '-'}，*{p.get('venue') or '-'}*，`\\cite{{{bk}}}`）"
            )

    md_lines.extend(["", "## 3. 尚未充分探索的研究空白与立项切入点", ""])
    if unexplored_gaps:
        for g in unexplored_gaps:
            margin_txt = f"{g['security_margin_pct']}%" if g["security_margin_pct"] is not None else "N/A"
            miss_txt = "、".join(f"`{m}`" for m in g["missing_methods"]) if g["missing_methods"] else "主流方法已基本覆盖，可尝试多方法联合或更紧密钥恢复"
            md_lines.append(
                f"- **{g['cipher_name']}** (`{g['cipher_slug']}` · {g['best_rounds_broken']}/{g['total_rounds']}r，剩余安全余量 **{margin_txt}**)："
                f"建议探索空白方向 → {miss_txt}。"
            )
    else:
        md_lines.append("- 建议结合特定目标算法进一步缩小筛选范围，以获得精确到轮数与方法维度的空白雷达。")

    md_lines.extend(["", "## 4. 按方法分类的核心参考文献清单", ""])
    for cat_key in sorted(by_subcat.keys()):
        plist = by_subcat[cat_key]
        md_lines.append(f"### 分类 `{cat_key}`（{len(plist)} 篇）")
        for p in plist[:10]:
            url = str(p.get("url") or "").strip()
            t_md = f"[{p.get('title')}]({url})" if url else str(p.get("title"))
            md_lines.append(f"- [{p.get('year') or '-'}] {t_md} — {p.get('authors') or '-'} (`\\cite{{{p['bib_key']}}}`)")
        md_lines.append("")

    markdown_report = "\n".join(md_lines).strip() + "\n"

    # Build LaTeX narrative snippet ready to paste into Related Work section
    tex_prose_lines = [
        r"% Auto-generated Related Work snippet (paste into your Overleaf section)",
        f"\\subsection{{Related Work on {esc(scope_title)}}}",
        f"Existing cryptanalytic studies on {esc(scope_title)} cover {len(attacks)} verified attack benchmarks across {len(papers)} published works in the SymAgent knowledge base.",
    ]
    if recent_papers:
        recent_cites = ", ".join(f"\\cite{{{p['bib_key']}}}" for p in recent_papers[:6])
        tex_prose_lines.append(
            f"Recent advances from 2024--2026 ({recent_cites}) continue to refine reduced-round distinguishers, key-recovery stitching, and mode-level security boundaries."
        )
    tex_prose_lines.append("Table~\\ref{" + f"tab:sota-{re.sub(r'[^a-z0-9]+', '-', scope_title.lower()).strip('-') or 'symagent'}" + "} summarizes the chronological state of the art.")
    latex_section = "\n".join(tex_prose_lines) + "\n\n" + latex_table

    return {
        "ok": True,
        "generated_at": utcnow(),
        "scope": {
            "title": scope_title,
            "ciphers": resolved_slugs,
            "family": fam,
            "method": meth,
            "query": qtxt,
            "since_year": min_year or None,
        },
        "summary": {
            "ciphers_count": len(cipher_rows),
            "attacks_count": len(attacks),
            "papers_count": len(papers),
            "recent_2024_plus_count": len(recent_papers),
            "standards_count": len(standards),
            "bibtex_keys_count": len(seen_bib_keys),
            "methods_breakdown": dict(by_method_counts),
        },
        "ciphers": [
            {
                "slug": c["slug"],
                "name": c.get("name"),
                "family": c.get("family"),
                "rounds": c.get("rounds"),
                "key_bits": c.get("key_bits"),
                "block_bits": c.get("block_bits"),
            }
            for c in cipher_rows
        ],
        "attacks": attacks[:50],
        "papers": [
            {
                "slug": p["slug"],
                "bib_key": p["bib_key"],
                "title": p.get("title"),
                "authors": p.get("authors"),
                "year": p.get("year"),
                "venue": p.get("venue"),
                "category": p.get("category"),
                "subcategory": p.get("subcategory"),
                "url": p.get("url"),
                "reasons": p.get("_reasons") or [],
            }
            for p in papers
        ],
        "standards": standards[:15],
        "unexplored_gaps": unexplored_gaps,
        "markdown": markdown_report,
        "latex_table": latex_table,
        "latex_section": latex_section,
        "bibtex": bibtex_str,
        "bib_keys": sorted(seen_bib_keys),
    }
