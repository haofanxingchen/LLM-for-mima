"""Paper selection and distillation-ready corpus export.

The platform already stores structured knowledge (43 ciphers, 300+ papers,
180+ verified attack records, 26 method cards).  To feed *other* models for
distillation this module:

1. ``select`` scores and balances papers across the teacher A–K categories,
   preferring papers with verified attack records, approved library cards and
   archived full text;
2. ``export`` writes a self-contained pack:
   - ``papers.jsonl``    one enriched record per paper (metadata, abstract,
     linked attacks, related method cards, library cards, optional page chunks)
   - ``tasks.jsonl``     distillation instruction/input records with output
     schemas (teacher model generates the answer)
   - ``verification_refs.jsonl``  structured KB facts used to verify outputs
   - ``dataset_card.md`` provenance, counts, selection criteria, licensing notes
   - ``manifest.json``   sha256 of every file and the selection rationale
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import library
from .db import jload, query

A_TO_K = ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K"]


def _tags(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(x) for x in value]
    return [str(x) for x in (jload(value, []) or [])]


def _paper_attacks(conn: sqlite3.Connection, slug: str) -> List[Dict[str, Any]]:
    rows = query(
        conn,
        "SELECT cipher_slug,variant,attack_type,model,access_model,balanced_bits,"
        "distinguisher_rounds,rounds_broken,total_rounds,time_log2,data_log2,memory_log2,"
        "probability_log2,year,verified,notes FROM attacks WHERE source_slug=? "
        "ORDER BY verified DESC, COALESCE(rounds_broken,distinguisher_rounds) DESC",
        (slug,),
    )
    return [dict(r) for r in rows]


def _paper_method_cards(conn: sqlite3.Connection, paper: Dict[str, Any]) -> List[Dict[str, Any]]:
    sub = str(paper.get("subcategory") or "").upper()
    tags = " ".join(_tags(paper.get("tags"))).lower()
    rows = [dict(r) for r in query(
        conn, "SELECT slug,name,name_zh,category,attack_type,status,summary FROM method_cards"
    )]
    out = []
    for card in rows:
        cat = str(card.get("category") or "").upper()
        attack = str(card.get("attack_type") or "").lower()
        text = " ".join(str(card.get(k) or "") for k in ("name", "name_zh", "summary", "attack_type")).lower()
        if (cat and cat == sub) or (attack and attack in tags) or any(
            tok and len(tok) > 3 and tok in text for tok in tags.split()
        ):
            out.append(card)
    return out[:6]


def _library_state(conn: sqlite3.Connection, slug: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    library.list_cards(conn, limit=1)  # ensures tables exist
    paper = library.get_paper(conn, slug)
    if not paper:
        return None, []
    cards = library.approved_cards_for_paper(conn, paper["paper_id"])
    return paper, cards


def score_paper(conn: sqlite3.Connection, paper: Dict[str, Any]) -> Dict[str, Any]:
    slug = str(paper["slug"])
    attacks = _paper_attacks(conn, slug)
    verified = [a for a in attacks if a.get("verified")]
    lib_paper, cards = _library_state(conn, slug)
    abstract = str(paper.get("abstract") or "")
    year = int(paper["year"]) if paper.get("year") else 0
    reasons: List[str] = []
    score = 0
    if len(abstract) >= 80:
        score += 3
        reasons.append("摘要完整")
    elif len(abstract) >= 20:
        score += 1
        reasons.append("摘要偏短")
    if paper.get("url"):
        score += 1
    if verified:
        score += 3 + min(2, len(verified) // 2)
        reasons.append(f"关联 {len(verified)} 条已核验攻击")
    elif attacks:
        score += 1
        reasons.append(f"关联 {len(attacks)} 条待核验攻击")
    if lib_paper:
        score += 3
        reasons.append(f"全文已归档（{lib_paper.get('total_pages')} 页）")
    if cards:
        score += 4
        reasons.append(f"{len(cards)} 张已审批知识卡")
    if year >= 2024:
        score += 2
        reasons.append("近三年")
    elif year >= 2022:
        score += 1
    if _tags(paper.get("tags")):
        score += 1
    item = dict(paper)
    item["tags"] = _tags(paper.get("tags"))
    item["score"] = score
    item["reasons"] = reasons
    item["attack_count"] = len(attacks)
    item["verified_attack_count"] = len(verified)
    item["library_paper_id"] = lib_paper["paper_id"] if lib_paper else None
    item["library_pages"] = lib_paper.get("total_pages") if lib_paper else 0
    item["approved_cards"] = len(cards)
    item["evidence_level"] = (
        "fulltext" if lib_paper else ("card" if cards else ("abstract" if len(abstract) >= 80 else "metadata"))
    )
    return item


def select(conn: sqlite3.Connection, *, categories: Optional[List[str]] = None,
           since: Optional[int] = None, until: Optional[int] = None,
           limit: int = 60, per_category: int = 4, require_abstract: bool = False,
           require_library: bool = False, include_extra: bool = False) -> Dict[str, Any]:
    sql = "SELECT * FROM papers WHERE 1=1"
    params: List[Any] = []
    if categories:
        marks = ",".join("?" for _ in categories)
        sql += f" AND UPPER(subcategory) IN ({marks})"
        params.extend([c.upper() for c in categories])
    if since:
        sql += " AND year>=?"
        params.append(int(since))
    if until:
        sql += " AND year<=?"
        params.append(int(until))
    rows = [dict(r) for r in query(conn, sql, params)]
    if not include_extra:
        rows = [r for r in rows if str(r.get("subcategory") or "").upper() in A_TO_K]
    scored = [score_paper(conn, p) for p in rows]
    if require_abstract:
        scored = [p for p in scored if len(str(p.get("abstract") or "")) >= 80]
    if require_library:
        scored = [p for p in scored if p.get("library_paper_id")]
    scored.sort(key=lambda p: (-p["score"], -(int(p.get("year") or 0)), str(p["slug"])))

    picked: List[Dict[str, Any]] = []
    seen: set = set()
    # Pass 1: balanced quota per category (A–K), preferring recent/high-score.
    cats = [c.upper() for c in (categories or A_TO_K)]
    for cat in cats:
        pool = [p for p in scored if str(p.get("subcategory") or "").upper() == cat]
        # diversify by year inside a category: put highest-score then fill
        for item in pool[: max(0, int(per_category))]:
            if item["slug"] not in seen and len(picked) < limit:
                picked.append(item)
                seen.add(item["slug"])
    # Pass 2: global fill.
    for item in scored:
        if len(picked) >= limit:
            break
        if item["slug"] not in seen:
            picked.append(item)
            seen.add(item["slug"])
    picked = picked[: max(1, int(limit))]
    by_cat: Dict[str, int] = {}
    for item in picked:
        key = str(item.get("subcategory") or "?")
        by_cat[key] = by_cat.get(key, 0) + 1
    return {
        "ok": True,
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "criteria": {
            "categories": cats, "since": since, "until": until, "limit": int(limit),
            "per_category": int(per_category), "require_abstract": bool(require_abstract),
            "require_library": bool(require_library), "include_extra": bool(include_extra),
        },
        "candidate_count": len(scored),
        "selected_count": len(picked),
        "by_category": by_cat,
        "items": picked,
    }


def _chunk_pages(pages: List[Tuple[int, str]], chunk_chars: int = 3200) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for num, text in pages:
        text = str(text or "").strip()
        if not text:
            continue
        buf = ""
        for para in re.split(r"\n\s*\n+", text):
            para = para.strip()
            if not para:
                continue
            if len(para) > chunk_chars:
                if buf:
                    out.append({"page": num, "text": buf.strip()})
                    buf = ""
                for i in range(0, len(para), chunk_chars):
                    out.append({"page": num, "text": para[i:i + chunk_chars]})
                continue
            if buf and len(buf) + len(para) + 2 > chunk_chars:
                out.append({"page": num, "text": buf.strip()})
                buf = ""
            buf = (buf + "\n\n" + para) if buf else para
        if buf:
            out.append({"page": num, "text": buf.strip()})
    return out


def _paper_bundle(conn: sqlite3.Connection, item: Dict[str, Any], *,
                  include_fulltext: bool = True, chunk_chars: int = 3200,
                  include_pending_cards: bool = False) -> Dict[str, Any]:
    slug = str(item["slug"])
    attacks = _paper_attacks(conn, slug)
    cards_method = _paper_method_cards(conn, item)
    lib_paper, approved = _library_state(conn, slug)
    cards = list(approved)
    if include_pending_cards and lib_paper:
        pending = library.list_cards(conn, status="pending", paper=lib_paper["paper_id"], limit=20)
        cards.extend(pending)
    chunks: List[Dict[str, Any]] = []
    if lib_paper and include_fulltext:
        page_rows = query(
            conn,
            "SELECT page,text FROM library_pages WHERE paper_id=? ORDER BY page",
            (lib_paper["paper_id"],),
        )
        chunks = _chunk_pages([(int(r["page"]), r["text"]) for r in page_rows], chunk_chars=chunk_chars)
    evidence_level = "fulltext" if chunks else ("card" if cards else (
        "abstract" if len(str(item.get("abstract") or "")) >= 80 else "metadata"))
    return {
        "slug": slug,
        "title": item["title"],
        "authors": item.get("authors"),
        "year": item.get("year"),
        "venue": item.get("venue"),
        "category": item.get("category"),
        "subcategory": item.get("subcategory"),
        "abstract": item.get("abstract"),
        "url": item.get("url"),
        "tags": item.get("tags") or [],
        "status": item.get("status"),
        "notes": item.get("notes"),
        "evidence_level": evidence_level,
        "selection_score": item.get("score"),
        "selection_reasons": item.get("reasons") or [],
        "attacks": attacks,
        "method_cards": cards_method,
        "library": {
            "paper_id": lib_paper["paper_id"] if lib_paper else None,
            "total_pages": lib_paper.get("total_pages") if lib_paper else 0,
            "cards": [
                {"id": c.get("id"), "title": c.get("title"), "status": c.get("status"),
                 "pages": c.get("pages"), "body": c.get("body"), "version": c.get("version")}
                for c in cards
            ],
        },
        "fulltext_chunks": chunks,
        "provenance": {
            "kb": "kb/literature/*.yaml",
            "url": item.get("url"),
            "library_paper_id": lib_paper["paper_id"] if lib_paper else None,
        },
    }


ATTACK_SCHEMA = {
    "cipher_slug": "算法 slug，如 present/gift/speck/ascon/trivium",
    "variant": "具体变体，如 PRESENT-80/GIFT-64/SPECK32/64",
    "attack_type": "differential/linear/integral/impossible-differential/boomerang/differential-linear/key-recovery/cube/collision/preimage/...",
    "model": "攻击模型，如 single-key/related-key/known-plaintext/chosen-plaintext",
    "access_model": "CPA/KPA/CCA/unknown",
    "distinguisher_rounds": "区分器轮数（整数或 null）",
    "rounds_broken": "攻破轮数（整数或 null）",
    "time_log2": "时间复杂度 log2（数字或 null）",
    "data_log2": "数据复杂度 log2（数字或 null）",
    "memory_log2": "存储复杂度 log2（数字或 null）",
    "probability_log2": "概率型攻击的 log2 概率（数字或 null）",
    "balanced_bits": "积分攻击平衡比特数（整数或 null）",
    "verified": "false（由人工/实验核验后才可改 true）",
    "notes": "原文依据/表号/页码；不确定就写 null，禁止编造",
}


def _distill_tasks(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    slug = bundle["slug"]
    head = (
        f"论文：{bundle['title']}（{bundle.get('year') or '-'}，{bundle.get('venue') or '-'}）\n"
        f"作者：{bundle.get('authors') or '-'}\n"
        f"类别：{bundle.get('subcategory') or '-'}；标签：{', '.join(bundle.get('tags') or []) or '-'}\n"
        f"摘要：{bundle.get('abstract') or '（缺失）'}\n"
    )
    excerpt = ""
    if bundle.get("fulltext_chunks"):
        first = bundle["fulltext_chunks"][0]
        excerpt = f"\n论文第 {first['page']} 页节选：\n{first['text'][:2600]}\n"
    cards_text = ""
    if bundle["library"].get("cards"):
        cards_text = "\n已审批知识卡：\n" + "\n".join(
            f"- {c['title']}（p.{c.get('pages') or '?'}）: {str(c.get('body') or '')[:800]}"
            for c in bundle["library"]["cards"]
        )
    tasks = [
        {
            "id": f"{slug}::method-card",
            "paper_slug": slug,
            "task_type": "method_card",
            "evidence_level": bundle["evidence_level"],
            "instruction": (
                "你是密码学教师模型。请把下面这篇论文蒸馏成一张可执行的方法卡。"
                "必须输出严格 JSON，字段：method_family、problem、assumptions（数组）、"
                "key_technique、complexity（含 data/time/memory 的 log2 或原文符号）、best_result、"
                "applicability、limitations、pitfalls（数组）、verification_recipe（数组）、"
                "evidence_level（abstract/fulltext/card）、uncertainties（数组）。"
                "不确定的数值写 null 并列入 uncertainties，禁止编造。"
            ),
            "input": head + excerpt + cards_text,
            "output_schema": {
                "method_family": "string", "problem": "string", "assumptions": ["string"],
                "key_technique": "string", "complexity": {"data": "number|null", "time": "number|null",
                                                           "memory": "number|null"},
                "best_result": "string", "applicability": "string", "limitations": "string",
                "pitfalls": ["string"], "verification_recipe": ["string"],
                "evidence_level": "abstract|fulltext|card", "uncertainties": ["string"],
            },
        },
        {
            "id": f"{slug}::attack-records",
            "paper_slug": slug,
            "task_type": "attack_record_extraction",
            "evidence_level": bundle["evidence_level"],
            "instruction": (
                "你是密码学信息抽取模型。请从论文材料中抽取所有可核验的攻击记录，"
                "输出严格 JSON：{\"records\": [ 每条记录符合给定字段 ], \"quotes\": [ 每条记录对应的原文句子或页码说明 ]}。"
                "没有明确给出的字段写 null，禁止猜测；如果材料只是摘要级线索，在 notes 中写“摘要级，待全文核验”。"
            ),
            "input": head + excerpt + cards_text,
            "output_schema": {"records": [ATTACK_SCHEMA], "quotes": ["string"]},
        },
        {
            "id": f"{slug}::claim-boundary",
            "paper_slug": slug,
            "task_type": "claim_boundary_critic",
            "evidence_level": bundle["evidence_level"],
            "instruction": (
                "你是严格的审稿人。请基于给定论文材料与结构化事实，指出："
                "(1) 可以写进论文/报告的主张；(2) 不能声称的主张（如首次/最优/完整密钥恢复）；"
                "(3) 需要补充的实验或证据；(4) 与平台当前能力的差距。"
                "输出严格 JSON：{\"can_claim\": [...], \"cannot_claim\": [...], \"needed_evidence\": [...], "
                "\"platform_gaps\": [...]}。"
            ),
            "input": head + excerpt + cards_text,
            "output_schema": {"can_claim": ["string"], "cannot_claim": ["string"],
                              "needed_evidence": ["string"], "platform_gaps": ["string"]},
        },
    ]
    return tasks


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def export(conn: sqlite3.Connection, out_dir: Path, *, slugs: Optional[List[str]] = None,
           categories: Optional[List[str]] = None, since: Optional[int] = None,
           limit: int = 60, per_category: int = 4, include_fulltext: bool = True,
           chunk_chars: int = 3200, include_pending_cards: bool = False,
           include_tasks: bool = True, require_library: bool = False) -> Dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if slugs:
        items = []
        for slug in slugs:
            row = query(conn, "SELECT * FROM papers WHERE slug=?", (slug,))
            if not row:
                raise ValueError(f"paper not found: {slug}")
            items.append(score_paper(conn, dict(row[0])))
        selection = {
            "criteria": {"slugs": slugs}, "selected_count": len(items),
            "by_category": {}, "items": items,
        }
    else:
        selection = select(conn, categories=categories, since=since, limit=limit,
                           per_category=per_category, require_library=require_library)
        items = selection["items"]
    bundles = [
        _paper_bundle(conn, item, include_fulltext=include_fulltext,
                      chunk_chars=chunk_chars, include_pending_cards=include_pending_cards)
        for item in items
    ]

    papers_path = out_dir / "papers.jsonl"
    with papers_path.open("w", encoding="utf-8") as fh:
        for bundle in bundles:
            fh.write(json.dumps(bundle, ensure_ascii=False) + "\n")

    tasks: List[Dict[str, Any]] = []
    refs: List[Dict[str, Any]] = []
    for bundle in bundles:
        if include_tasks:
            tasks.extend(_distill_tasks(bundle))
        refs.append({
            "paper_slug": bundle["slug"],
            "title": bundle["title"],
            "attacks": bundle["attacks"],
            "method_cards": [
                {k: card.get(k) for k in ("slug", "name", "name_zh", "category", "attack_type", "status")}
                for card in bundle["method_cards"]
            ],
            "approved_cards": [
                {"id": c.get("id"), "title": c.get("title"), "pages": c.get("pages"), "body": c.get("body")}
                for c in bundle["library"]["cards"] if c.get("status") == "approved"
            ],
        })

    files: Dict[str, Dict[str, Any]] = {}

    def _register(path: Path) -> None:
        files[path.name] = {"bytes": path.stat().st_size, "sha256": _sha256_file(path)}

    _register(papers_path)
    if include_tasks:
        tasks_path = out_dir / "tasks.jsonl"
        with tasks_path.open("w", encoding="utf-8") as fh:
            for task in tasks:
                fh.write(json.dumps(task, ensure_ascii=False) + "\n")
        _register(tasks_path)
    refs_path = out_dir / "verification_refs.jsonl"
    with refs_path.open("w", encoding="utf-8") as fh:
        for ref in refs:
            fh.write(json.dumps(ref, ensure_ascii=False) + "\n")
    _register(refs_path)

    evidence_counts: Dict[str, int] = {}
    for bundle in bundles:
        key = bundle["evidence_level"]
        evidence_counts[key] = evidence_counts.get(key, 0) + 1
    by_category: Dict[str, int] = {}
    for bundle in bundles:
        key = str(bundle.get("subcategory") or "?")
        by_category[key] = by_category.get(key, 0) + 1
    total_chunks = sum(len(b.get("fulltext_chunks") or []) for b in bundles)
    generated_at = dt.datetime.now().isoformat(timespec="seconds")

    card_lines = [
        "# 论文蒸馏语料数据卡（Dataset Card）",
        "",
        f"- 生成时间：{generated_at}",
        f"- 论文数：{len(bundles)}；蒸馏任务数：{len(tasks)}；全文分块数：{total_chunks}",
        f"- 证据等级分布：{json.dumps(evidence_counts, ensure_ascii=False)}",
        f"- A–K 类别分布：{json.dumps(by_category, ensure_ascii=False)}",
        "",
        "## 选材标准",
        "",
        "- 优先：摘要完整、关联已核验攻击记录、全文已归档、已审批知识卡、近三年论文；",
        "- 均衡：按 A–K 每类配额选取，再按得分补齐；",
        "- 所有结构化事实来自本地 KB（`kb/literature`、`kb/benchmarks`、`kb/methods`、`data/library`），",
        "  每条记录保留 `source_slug` 与 `url` 便于追溯。",
        "",
        "## 文件说明",
        "",
        "- `papers.jsonl`：每行一篇论文的完整记录（元数据、摘要、关联攻击、方法卡、知识卡、全文分块）；",
        "- `tasks.jsonl`：教师模型蒸馏任务（instruction + input + 输出 JSON schema）；",
        "- `verification_refs.jsonl`：用于校验教师输出的结构化事实（不放进任务输入）；",
        "- `manifest.json`：所有文件 sha256 与选材清单；",
        "- `dataset_card.md`：本文件。",
        "",
        "## 使用建议",
        "",
        "```powershell",
        "# 1) 归档论文 PDF（可选，但能显著提升证据等级）",
        "symagent library-add papers/ --ingest",
        "symagent library-card-add <paper> --title ... --body ... --pages 3-4",
        "symagent library-card-review <id> --approve",
        "# 2) 重新选材并导出",
        "symagent distill-export --out data/distill/pack-01 --per-category 4 --limit 60",
        "```",
        "",
        "把 `tasks.jsonl` 的 `instruction+input` 发给教师模型，要求严格 JSON 输出；",
        "再用 `verification_refs.jsonl` 与 `symagent kb-extract`/`check_claim_contract` 的规则核对数值，",
        "核验通过的摘要/方法卡再以 `library-card-add` + `library-card-review --approve` 回流知识库。",
        "",
        "## 边界与许可",
        "",
        "- 仅收录公开论文的元数据、摘要与用户本地归档的 PDF 文本；请遵守各论文/会议/出版方许可，不要分发未授权全文。",
        "- `evidence_level=abstract` 的样本只能用于方法/思路蒸馏，不得当作具体复杂度数值的可靠来源。",
        "- 蒸馏输出中的 `verified` 一律为 false，需人工/实验核验后才能进入正式知识库。",
    ]
    card_path = out_dir / "dataset_card.md"
    card_path.write_text("\n".join(card_lines) + "\n", encoding="utf-8")
    _register(card_path)

    manifest = {
        "generated_at": generated_at,
        "criteria": selection.get("criteria"),
        "selected_count": len(bundles),
        "selected": [
            {"slug": b["slug"], "title": b["title"], "year": b["year"],
             "subcategory": b["subcategory"], "evidence_level": b["evidence_level"],
             "score": b.get("selection_score"), "reasons": b.get("selection_reasons")}
            for b in bundles
        ],
        "stats": {
            "papers": len(bundles), "tasks": len(tasks), "chunks": total_chunks,
            "by_category": by_category, "by_evidence_level": evidence_counts,
        },
        "files": files,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, "out_dir": str(out_dir), "manifest": manifest,
            "files": {**files, manifest_path.name: {"bytes": manifest_path.stat().st_size}}}


EVIDENCE_RANK = {"metadata": 0, "abstract": 1, "card": 2, "fulltext": 3}
OVERCLAIM_PHRASES = (
    "首次", "首创", "最优", "first", "optimal", "best known", "已证明", "proven",
    "攻破全轮", "full-round break", "full round break", "无条件安全", "unconditionally secure",
)
ATTACK_NUMERIC_FIELDS = (
    "distinguisher_rounds", "rounds_broken", "time_log2", "data_log2", "memory_log2",
    "probability_log2", "balanced_bits",
)


def _read_jsonl(path: Path) -> List[Any]:
    records: List[Any] = []
    for line_no, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            records.append(json.loads(raw))
        except json.JSONDecodeError as exc:
            records.append({"_parse_error": f"line {line_no}: {exc}"})
    return records


def _normalise_output(obj: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except json.JSONDecodeError as exc:
            return None, f"output is not valid JSON: {exc}"
    if not isinstance(obj, dict):
        return None, f"output must be a JSON object, got {type(obj).__name__}"
    return obj, None


def _schema_missing(output: Dict[str, Any], schema: Dict[str, Any]) -> List[str]:
    if not isinstance(schema, dict):
        return []
    missing = []
    for key in schema:
        if key not in output:
            missing.append(key)
    return missing


def verify_outputs(outputs_path: Path, *, pack_dir: Optional[Path] = None,
                   tasks_path: Optional[Path] = None, refs_path: Optional[Path] = None,
                   strict: bool = False) -> Dict[str, Any]:
    """Verify teacher-model JSONL outputs against a distillation pack.

    Checks: task id exists, output parses as JSON object, required schema keys,
    evidence-level over-claim, ``verified`` must stay false in extracted attack
    records, numeric fields vs. KB reference facts (conflict), basic ranges and
    forbidden over-claim wording in ``can_claim``.
    """
    pack = Path(pack_dir) if pack_dir else None
    tasks_file = Path(tasks_path) if tasks_path else (pack / "tasks.jsonl" if pack else None)
    refs_file = Path(refs_path) if refs_path else (pack / "verification_refs.jsonl" if pack else None)
    tasks: Dict[str, Dict[str, Any]] = {}
    if tasks_file and tasks_file.is_file():
        for item in _read_jsonl(tasks_file):
            if isinstance(item, dict) and item.get("id"):
                tasks[str(item["id"])] = item
    refs: Dict[str, List[Dict[str, Any]]] = {}
    if refs_file and refs_file.is_file():
        for item in _read_jsonl(refs_file):
            if isinstance(item, dict) and item.get("paper_slug"):
                refs[str(item["paper_slug"])] = list(item.get("attacks") or [])

    records = _read_jsonl(Path(outputs_path))
    issues: List[Dict[str, Any]] = []
    task_results: List[Dict[str, Any]] = []
    counts = {"passed": 0, "warnings": 0, "failed": 0}

    def add_issue(record_index: int, task_id: Optional[str], severity: str, code: str, message: str) -> None:
        issues.append({"record": record_index, "task_id": task_id, "severity": severity,
                       "code": code, "message": message})

    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            add_issue(idx, None, "error", "invalid_record", "record must be a JSON object")
            counts["failed"] += 1
            continue
        if "_parse_error" in record:
            add_issue(idx, None, "error", "invalid_json", record["_parse_error"])
            counts["failed"] += 1
            continue
        task_id = record.get("id") or record.get("task_id")
        output_raw = record.get("output") if "output" in record else {
            k: v for k, v in record.items() if k not in ("id", "task_id", "model", "meta", "usage")
        }
        output, parse_err = _normalise_output(output_raw)
        record_errors = 0
        record_warns = 0

        def err(code: str, msg: str) -> None:
            nonlocal record_errors
            record_errors += 1
            add_issue(idx, task_id, "error", code, msg)

        def warn(code: str, msg: str) -> None:
            nonlocal record_warns
            record_warns += 1
            add_issue(idx, task_id, "warning", code, msg)

        if not task_id or str(task_id) not in tasks:
            err("unknown_task", f"task id not found in tasks.jsonl: {task_id!r}")
            counts["failed"] += 1
            task_results.append({"record": idx, "task_id": task_id, "status": "fail"})
            continue
        task = tasks[str(task_id)]
        if parse_err:
            add_issue(idx, str(task_id), "error", "invalid_output", f"output: {parse_err}")
            counts["failed"] += 1
            task_results.append({"record": idx, "task_id": task_id, "status": "fail"})
            continue

        schema = task.get("output_schema") or {}
        missing = _schema_missing(output, schema)
        if missing:
            err("schema_missing_keys", f"missing keys: {', '.join(missing)}")
        task_type = str(task.get("task_type") or "")
        paper_slug = str(task.get("paper_slug") or "")
        ref_attacks = refs.get(paper_slug, [])

        if task_type == "method_card":
            level = str(output.get("evidence_level") or "").lower()
            task_level = str(task.get("evidence_level") or "metadata").lower()
            if level and level not in EVIDENCE_RANK:
                err("invalid_evidence_level", f"unknown evidence_level: {level}")
            elif level and EVIDENCE_RANK.get(level, 0) > EVIDENCE_RANK.get(task_level, 0):
                (err if strict else warn)(
                    "evidence_level_overclaim",
                    f"output claims evidence_level={level} but task input is {task_level}",
                )
            if "assumptions" in output and not isinstance(output["assumptions"], list):
                err("schema_type", "assumptions must be a list")
            if "complexity" in output and not isinstance(output["complexity"], dict):
                err("schema_type", "complexity must be an object")

        elif task_type == "attack_record_extraction":
            recs = output.get("records")
            if not isinstance(recs, list):
                err("schema_type", "records must be a list")
                recs = []
            quotes = output.get("quotes")
            if "quotes" in schema and not isinstance(quotes, list):
                warn("schema_type", "quotes should be a list")
            for ri, item in enumerate(recs):
                if not isinstance(item, dict):
                    err("schema_type", f"records[{ri}] must be an object")
                    continue
                unknown = sorted(set(item) - set(ATTACK_SCHEMA))
                if unknown:
                    warn("unknown_fields", f"records[{ri}] has fields outside schema: {', '.join(unknown)}")
                if item.get("verified") is True:
                    err("verified_not_allowed", f"records[{ri}] sets verified=true; extracted records must stay unverified")
                for field in ("time_log2", "data_log2", "memory_log2"):
                    val = item.get(field)
                    if isinstance(val, (int, float)) and val < 0:
                        err("range_error", f"records[{ri}].{field}={val} must be >= 0")
                prob = item.get("probability_log2")
                if isinstance(prob, (int, float)) and prob > 0:
                    err("range_error", f"records[{ri}].probability_log2={prob} must be <= 0")
                for field in ("distinguisher_rounds", "rounds_broken", "balanced_bits"):
                    val = item.get(field)
                    if isinstance(val, (int, float)) and val < 0:
                        err("range_error", f"records[{ri}].{field}={val} must be >= 0")
                # Conflict check against verified KB reference records.
                ref_matches = [
                    a for a in ref_attacks
                    if str(a.get("cipher_slug") or "").lower() == str(item.get("cipher_slug") or "").lower()
                    and str(a.get("attack_type") or "").lower() == str(item.get("attack_type") or "").lower()
                    and (not item.get("variant") or not a.get("variant")
                         or str(a.get("variant")).lower() == str(item.get("variant")).lower())
                    and bool(a.get("verified"))
                ]
                if ref_matches:
                    for field in ATTACK_NUMERIC_FIELDS:
                        mv = item.get(field)
                        if not isinstance(mv, (int, float)):
                            continue
                        ref_vals = [float(a[field]) for a in ref_matches if isinstance(a.get(field), (int, float))]
                        if ref_vals and all(abs(mv - rv) > 0.05 for rv in ref_vals):
                            (err if strict else warn)(
                                "reference_conflict",
                                f"records[{ri}].{field}={mv} conflicts with KB verified values {ref_vals}",
                            )
                if not any(item.get(f) not in (None, "", []) for f in ("notes", "distinguisher_rounds", "rounds_broken", "probability_log2")):
                    warn("empty_record", f"records[{ri}] has almost no extracted facts")

        elif task_type == "claim_boundary_critic":
            for key in ("can_claim", "cannot_claim", "needed_evidence", "platform_gaps"):
                if key in output and not isinstance(output[key], list):
                    err("schema_type", f"{key} must be a list")
            can_claim = output.get("can_claim") if isinstance(output.get("can_claim"), list) else []
            for text in can_claim:
                low = str(text).lower()
                for phrase in OVERCLAIM_PHRASES:
                    if phrase in low:
                        (err if strict else warn)(
                            "forbidden_claim", f"can_claim uses over-claim wording '{phrase}': {str(text)[:80]}"
                        )
                        break

        status = "fail" if record_errors else ("warn" if record_warns else "pass")
        if status == "fail":
            counts["failed"] += 1
        elif status == "warn":
            counts["warnings"] += 1
        else:
            counts["passed"] += 1
        task_results.append({"record": idx, "task_id": str(task_id), "task_type": task_type,
                             "paper_slug": paper_slug, "status": status,
                             "errors": record_errors, "warnings": record_warns})

    total = len(records)
    report = {
        "ok": counts["failed"] == 0,
        "outputs": str(outputs_path),
        "tasks_loaded": len(tasks),
        "total": total,
        "counts": counts,
        "strict": bool(strict),
        "issues": issues,
        "tasks": task_results,
    }
    return report


def markdown_verification(report: Dict[str, Any]) -> str:
    c = report.get("counts") or {}
    lines = [
        "# 教师模型蒸馏输出校验报告",
        "",
        f"- 输出文件：`{report.get('outputs')}`",
        f"- 已加载任务：{report.get('tasks_loaded')}；校验记录：{report.get('total')}；strict={report.get('strict')}",
        f"- 结论：**{'通过' if report.get('ok') else '未通过'}** "
        f"（pass {c.get('passed', 0)} / warn {c.get('warnings', 0)} / fail {c.get('failed', 0)}）",
        "",
    ]
    issues = report.get("issues") or []
    if issues:
        lines += ["## 问题列表", "", "| 记录 | task | 级别 | 代码 | 说明 |", "| ---: | --- | --- | --- | --- |"]
        for it in issues:
            lines.append(
                f"| {it['record']} | `{it.get('task_id')}` | {it['severity']} | `{it['code']}` | "
                f"{str(it['message']).replace('|', '/')} |"
            )
        lines.append("")
    else:
        lines += ["未发现问题。", ""]
    return "\n".join(lines)


def markdown_selection(report: Dict[str, Any]) -> str:
    lines = [
        "# 蒸馏论文选材",
        "",
        f"- 生成时间：{report.get('generated_at')}",
        f"- 候选论文：{report.get('candidate_count')}；选中：{report.get('selected_count')}",
        f"- 类别分布：{json.dumps(report.get('by_category') or {}, ensure_ascii=False)}",
        "",
        "| 分数 | 类别 | 年份 | 证据等级 | 论文 | 选中理由 |",
        "| ---: | --- | ---: | --- | --- | --- |",
    ]
    for item in report.get("items") or []:
        title = str(item.get("title") or "")[:70]
        reasons = "；".join(item.get("reasons") or []) or "-"
        lines.append(
            f"| {item.get('score')} | {item.get('subcategory') or '-'} | {item.get('year') or '-'} | "
            f"{item.get('evidence_level')} | `{item.get('slug')}` {title} | {reasons} |"
        )
    return "\n".join(lines) + "\n"
