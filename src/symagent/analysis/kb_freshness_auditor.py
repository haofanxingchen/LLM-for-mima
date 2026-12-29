"""Automated 15-Point Deep Forensic KB Truth, Consistency & Freshness Auditor (Phase 34 + Phase 36 + Phase 42 + Phase 45, Engine #42).

Permanently guards SymAgent's Knowledge Base (ciphers, standards, papers,
attack benchmarks, code templates, skills, receipts, BibTeX, knowledge graph,
and runnable reproductions) against factual errors, internal contradictions,
stale draft/deprecation statuses, placeholder authors/abstracts, cross-domain
RFC/DOI/ePrint duplicates, semantic ePrint-vs-Journal near-duplicates, broken
local paths, attack/paper year drifts, uncovered ciphers, and benchmark anomalies.

CLI:   ``symagent kb-audit [--json]``
MCP:   ``symagent_kb_freshness_audit`` (#34)
Agent: ``run_advanced_primitive(primitive="kb_freshness_audit")`` (#42)
Web:   ``/api/kb-freshness.json`` and integrated panel on ``/db-audit``
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from ..config import DB_PATH, KB_DIR

ROOT_DIR = KB_DIR.parent
DATA_DIR = ROOT_DIR / "data"

_PLACEHOLDER_AUTHOR_RE = re.compile(
    r"(see\s+doi|see\s+eprint|unknown|tbd|n/a|待核验|待补|^various$)", re.I
)


def _norm_title(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def _extract_canonical_ids(url: str) -> List[str]:
    u = (url or "").strip().lower()
    ids: List[str] = []
    for m in re.finditer(r"eprint\.iacr\.org/(\d{4})/(\d+)", u):
        ids.append(f"eprint:{m.group(1)}/{int(m.group(2))}")
    for m in re.finditer(r"rfc(?:/|-)(\d{3,5})(?:\b|$|#|\.)", u):
        ids.append(f"rfc:{int(m.group(1))}")
    for m in re.finditer(r"datatracker\.ietf\.org/doc/html/rfc(\d{3,5})", u):
        ids.append(f"rfc:{int(m.group(1))}")
    for m in re.finditer(r"arxiv\.org/abs/(\d{4}\.\d+)", u):
        ids.append(f"arxiv:{m.group(1)}")
    for m in re.finditer(r"doi\.org/(10\.\d{4,9}/[^\s\"'<>#]+)", u):
        ids.append("doi:" + m.group(1).rstrip(".,;)/"))
    return sorted(set(ids))


def run_kb_freshness_audit(
    conn: Optional[sqlite3.Connection] = None,
    *,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run all 16 automated deep forensic KB truth, consistency, and freshness checks."""
    t0 = time.perf_counter()
    owned_conn = False
    if conn is None:
        conn = sqlite3.connect(db_path or DB_PATH)
        conn.row_factory = sqlite3.Row
        owned_conn = True

    try:
        from .. import capabilities, ciphers as ciphers_pkg
        from . import paper_repro_suite as prs

        checks: Dict[str, Dict[str, Any]] = {}

        # ------------------------------------------------------------------
        # Check 1: Cipher specs internal consistency (rounds, variants, KATs, stale draft tags)
        # ------------------------------------------------------------------
        cipher_specs: Dict[str, Dict[str, Any]] = {}
        cipher_variants_rounds: Dict[str, set] = {}
        cipher_issues: List[str] = []
        for p in sorted((KB_DIR / "ciphers").glob("*.yaml")):
            raw_txt = p.read_text(encoding="utf-8")
            doc = yaml.safe_load(raw_txt) or {}
            c = doc.get("cipher") or {}
            slug = str(c.get("slug") or p.stem)
            cipher_specs[slug] = c
            vset = {int(v["rounds"]) for v in (doc.get("variants") or []) if v.get("rounds") is not None}
            if c.get("rounds") is not None:
                vset.add(int(c["rounds"]))
            cipher_variants_rounds[slug] = vset
            spec = c.get("spec") or {}
            if spec.get("init_clocks") is not None and c.get("rounds") is not None:
                if int(spec["init_clocks"]) != int(c["rounds"]):
                    cipher_issues.append(f"{slug}: cipher.rounds={c['rounds']} != spec.init_clocks={spec['init_clocks']}")
            vnames = {v.get("name") for v in (doc.get("variants") or []) if v.get("name")}
            for tv in doc.get("test_vectors") or []:
                if tv.get("variant") and vnames and tv["variant"] not in vnames:
                    cipher_issues.append(f"{slug}: test_vector variant {tv['variant']!r} missing from variants")
            yr = c.get("year")
            if not yr or not (1970 <= int(yr) <= 2026):
                cipher_issues.append(f"{slug}: invalid release year {yr!r}")
            low_txt = raw_txt.lower()
            if "draft-irtf-cfrg-aegis" in low_txt or "draft-irtf-cfrg-kangarootwelve" in low_txt:
                cipher_issues.append(f"{slug}: stale finalized IRTF draft reference (use RFC 10032 / RFC 9861)")

        checks["cipher_specs"] = {
            "name": "算法档案内部一致性与规格校验",
            "total": len(cipher_specs),
            "issues": cipher_issues,
            "passed": len(cipher_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 2: Standards freshness (SP 800-232 final, RFC 10032/9861 published, SP 800-38G FF3/FF3-1 removed)
        # ------------------------------------------------------------------
        std_doc = yaml.safe_load((KB_DIR / "standards" / "standards.yaml").read_text(encoding="utf-8"))
        std_list = std_doc["standards"] if isinstance(std_doc, dict) else std_doc
        std_issues: List[str] = []
        for s in std_list:
            slug = str(s.get("slug") or "")
            sid = str(s.get("standard_id") or "")
            algs = [str(a) for a in (s.get("algorithms") or [])]
            blob = f"{slug} {sid} {s.get('title','')} {s.get('scope','')} {s.get('notes','')} {s.get('url','')}".lower()
            if "800-38g" in blob and any(a.upper() in ("FF3", "FF3-1") for a in algs):
                std_issues.append(f"{slug}: FF3/FF3-1 were deprecated & removed in NIST SP 800-38G Rev.1 (Feb 2025)")
            if "draft-irtf-cfrg-aegis-aead" in str(s.get("url") or "").lower() or "draft-irtf-cfrg-aegis-aead" in sid.lower():
                std_issues.append(f"{slug}: AEGIS published as IRTF RFC 10032 (Sept 2026); stale draft reference")
            if "draft-irtf-cfrg-kangarootwelve" in str(s.get("url") or "").lower():
                std_issues.append(f"{slug}: KangarooTwelve/TurboSHAKE published as IRTF RFC 9861 (Oct 2025)")
            if not s.get("url"):
                std_issues.append(f"{slug}: missing authoritative reference URL")

        checks["standards_freshness"] = {
            "name": "国际/国密标准时效性与弃用状态核查",
            "total": len(std_list),
            "issues": std_issues,
            "passed": len(std_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 3: Papers metadata completeness & exact title/URL dedup
        # ------------------------------------------------------------------
        db_papers = list(conn.execute("SELECT slug, title, authors, year, venue, url, abstract FROM papers ORDER BY slug"))
        paper_meta_issues: List[str] = []
        by_norm_title: Dict[str, List[str]] = defaultdict(list)
        by_norm_url: Dict[str, List[str]] = defaultdict(list)
        paper_year_map: Dict[str, int] = {}
        for r in db_papers:
            slug = str(r["slug"])
            title = str(r["title"] or "")
            authors = str(r["authors"] or "").strip()
            url = str(r["url"] or "").strip()
            yr = r["year"]
            if yr is not None:
                paper_year_map[slug] = int(yr)
            if not authors:
                paper_meta_issues.append(f"{slug}: missing authors")
            if not yr or not (1970 <= int(yr) <= 2026):
                paper_meta_issues.append(f"{slug}: invalid year {yr!r}")
            if not url:
                paper_meta_issues.append(f"{slug}: missing URL")
            if "10032" in title and "draft-irtf-cfrg-aegis-aead" in url:
                paper_meta_issues.append(f"{slug}: stale draft URL for published RFC 10032")
            nt = _norm_title(title)
            if nt:
                by_norm_title[nt].append(slug)
            if url:
                by_norm_url[url.lower().rstrip("/")].append(slug)

        exact_dup_titles = [f"dup_title:{slugs}" for slugs in by_norm_title.values() if len(slugs) > 1]
        exact_dup_urls = [f"dup_url:{slugs}" for slugs in by_norm_url.values() if len(slugs) > 1]
        paper_all_issues = paper_meta_issues + exact_dup_titles + exact_dup_urls

        checks["papers_metadata_and_dedup"] = {
            "name": "文献元数据完整性与严格去重校验",
            "total": len(db_papers),
            "issues": paper_all_issues,
            "passed": len(paper_all_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 4: 100% 1-to-1 Paper <-> Runnable Reproduction Alignment
        # ------------------------------------------------------------------
        db_paper_slugs = {str(r["slug"]) for r in db_papers}
        repro_slugs = set(prs.REPRODUCTIONS.keys())
        missing_repro = sorted(db_paper_slugs - repro_slugs)
        orphan_repro = sorted(repro_slugs - db_paper_slugs)
        repro_issues = [f"missing_repro:{s}" for s in missing_repro] + [f"orphan_repro:{s}" for s in orphan_repro]
        checks["paper_repro_alignment"] = {
            "name": "论文与可运行复现引擎 1-to-1 对齐校验",
            "total": len(db_paper_slugs),
            "issues": repro_issues,
            "passed": len(repro_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 5: Attack Benchmarks Mathematical, Round & Citation Consistency
        # ------------------------------------------------------------------
        db_attacks = list(
            conn.execute(
                """
                SELECT id, cipher_slug, variant, attack_type, model, rounds_broken, total_rounds,
                       distinguisher_rounds, time_log2, data_log2, memory_log2, year, source_slug
                FROM attacks ORDER BY id
                """
            )
        )
        atk_issues: List[str] = []
        seen_atk_sigs: Dict[tuple, int] = {}
        for a in db_attacks:
            cs = str(a["cipher_slug"])
            var = str(a["variant"] or "")
            rb = a["rounds_broken"]
            tr = a["total_rounds"]
            dr = a["distinguisher_rounds"]
            tlog = a["time_log2"]
            mlog = a["memory_log2"]
            src = str(a["source_slug"] or "")
            sig = (cs.lower(), var.lower(), str(a["attack_type"]).lower(), str(a["model"]).lower(), rb, tr, src.lower())
            if sig in seen_atk_sigs:
                atk_issues.append(f"duplicate_attack:{cs}/{var}/{a['attack_type']}/{src}")
            seen_atk_sigs[sig] = int(a["id"])
            if rb is not None and tr is not None and int(rb) > int(tr):
                atk_issues.append(f"rb>tr:{cs}/{var} ({rb}>{tr})")
            if dr is not None and rb is not None and int(dr) > int(rb):
                atk_issues.append(f"dr>rb:{cs}/{var} ({dr}>{rb})")
            if tr is not None and cs in cipher_variants_rounds and cipher_variants_rounds[cs]:
                if int(tr) not in cipher_variants_rounds[cs]:
                    atk_issues.append(f"total_rounds_mismatch:{cs}/{var} tr={tr} not in {sorted(cipher_variants_rounds[cs])}")
            if tlog is not None and float(tlog) <= 0:
                atk_issues.append(f"nonpos_time:{cs}/{var} time_log2={tlog}")
            if (
                mlog is not None
                and tlog is not None
                and float(mlog) > float(tlog) + 1.0
                and str(a["attack_type"]) in ("collision", "second-preimage", "preimage")
            ):
                atk_issues.append(f"impossible_hash_mem>time:{cs}/{var} mem={mlog} > time={tlog}")
            if not src or src not in db_paper_slugs:
                atk_issues.append(f"broken_source_slug:{cs}/{var} src={src!r}")

        checks["attack_benchmarks"] = {
            "name": "攻击基准数学合理性、轮数对齐与论文出处核查",
            "total": len(db_attacks),
            "issues": atk_issues,
            "passed": len(atk_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 6: Code Templates Local Paths & Fresh Descriptions
        # ------------------------------------------------------------------
        tpl_doc = yaml.safe_load((KB_DIR / "code" / "templates.yaml").read_text(encoding="utf-8"))
        tpl_list = tpl_doc["templates"] if isinstance(tpl_doc, dict) else tpl_doc
        tpl_issues: List[str] = []
        for t in tpl_list:
            pstr = str(t.get("path") or "")
            if pstr.startswith(("src/", "scripts/", "kb/", "docs/")):
                if not (ROOT_DIR / pstr).exists():
                    tpl_issues.append(f"missing_local_path:{t.get('slug')}->{pstr}")
            desc = f"{t.get('name','')} {t.get('description','')}"
            if re.search(r"\b750[-\s]*(Paper|篇)", desc, re.I):
                tpl_issues.append(f"stale_count_750:{t.get('slug')}")

        checks["code_templates"] = {
            "name": "可执行代码模板路径存在性与描述时效校验",
            "total": len(tpl_list),
            "issues": tpl_issues,
            "passed": len(tpl_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 7: Cipher Reference Implementations & Capabilities 100% Coverage
        # ------------------------------------------------------------------
        db_cipher_slugs = {str(r[0]) for r in conn.execute("SELECT slug FROM ciphers")}
        impl_slugs = set(ciphers_pkg.supported())
        cap_rows = capabilities.matrix()
        cap_ciphers = {
            str(r["cipher"])
            for r in cap_rows
            if r.get("cipher") and str(r.get("method") or "") not in ("vector-verify", "component-check")
        }
        cov_issues: List[str] = []
        for s in sorted(db_cipher_slugs - impl_slugs):
            cov_issues.append(f"unimplemented_cipher:{s}")
        for s in sorted(db_cipher_slugs - cap_ciphers):
            cov_issues.append(f"missing_capability:{s}")
        checks["cipher_capability_coverage"] = {
            "name": "参考算法实现与分析能力矩阵 100% 覆盖校验",
            "total": len(db_cipher_slugs),
            "issues": cov_issues,
            "passed": len(cov_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 8: Benchmark SOTA Recency Summary (2024-2026 Frontier Coverage)
        # ------------------------------------------------------------------
        recent_papers = sum(1 for y in paper_year_map.values() if y >= 2024)
        recent_attacks = sum(1 for a in db_attacks if (a["year"] or 0) >= 2024)
        checks["frontier_recency"] = {
            "name": "2024–2026 前沿文献与攻击进展覆盖度",
            "total": recent_papers,
            "recent_papers_2024_2026": recent_papers,
            "recent_attacks_2024_2026": recent_attacks,
            "issues": [] if (recent_papers >= 100 and recent_attacks >= 50) else ["low_recent_coverage"],
            "passed": recent_papers >= 100 and recent_attacks >= 50,
        }

        # ------------------------------------------------------------------
        # Check 9 (Phase 36): Placeholder Author & Non-Empty Abstract Quality Audit
        # ------------------------------------------------------------------
        quality_issues: List[str] = []
        for r in db_papers:
            slug = str(r["slug"])
            auth = str(r["authors"] or "").strip()
            abst = str(r["abstract"] or "").strip()
            if len(auth) < 4 or _PLACEHOLDER_AUTHOR_RE.search(auth):
                quality_issues.append(f"placeholder_author:{slug}({auth!r})")
            if len(abst) < 15:
                quality_issues.append(f"empty_or_short_abstract:{slug}")
        checks["placeholder_authors_and_abstracts"] = {
            "name": "文献真实作者核验与 100% 摘要完整性检查",
            "total": len(db_papers),
            "issues": quality_issues,
            "passed": len(quality_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 10 (Phase 36): Cross-Domain Canonical RFC/DOI/ePrint/arXiv ID Deduplication
        # ------------------------------------------------------------------
        by_cid: Dict[str, List[str]] = defaultdict(list)
        for r in db_papers:
            for cid in _extract_canonical_ids(str(r["url"] or "")):
                by_cid[cid].append(str(r["slug"]))
        cid_issues = [f"dup_canonical_id:{cid}:{slugs}" for cid, slugs in sorted(by_cid.items()) if len(slugs) > 1]
        checks["canonical_id_dedup"] = {
            "name": "跨域名 RFC / DOI / ePrint / arXiv 规范标识符去重",
            "total": len(by_cid),
            "issues": cid_issues,
            "passed": len(cid_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 11 (Phase 36): Standards ID Uniqueness & Legacy Deprecation Hygiene
        # ------------------------------------------------------------------
        hygiene_issues: List[str] = []
        by_sid: Dict[str, List[str]] = defaultdict(list)
        for s in std_list:
            slug = str(s.get("slug") or "")
            sid = str(s.get("standard_id") or "").strip()
            by_sid[sid.lower()].append(slug)
            if s.get("status") == "current":
                algs_up = {str(a).upper() for a in (s.get("algorithms") or [])}
                if algs_up and algs_up.issubset({"HMAC-SHA-1", "HMAC-MD5", "RC4", "MD4", "MD5", "DES", "3DES", "TDEA", "OCB2", "AES-OCB2"}):
                    hygiene_issues.append(f"deprecated_marked_current:{slug}({sorted(algs_up)})")
        for sid, slugs in sorted(by_sid.items()):
            if sid and len(slugs) > 1:
                hygiene_issues.append(f"dup_standard_id:{sid}:{slugs}")
        checks["standards_hygiene_and_ids"] = {
            "name": "标准编号唯一性与弃用算法状态卫生核查",
            "total": len(std_list),
            "issues": hygiene_issues,
            "passed": len(hygiene_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 12 (Phase 36): 3-Way Paper <-> SKILL.md <-> Verified Receipt Alignment
        # ------------------------------------------------------------------
        sync_issues: List[str] = []
        skills_root = KB_DIR / "skills"
        receipt_path = DATA_DIR / "repro_all_results.json"
        receipts = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path.exists() else {}
        for slug in sorted(db_paper_slugs):
            meta = prs.REPRODUCTIONS.get(slug)
            if not meta:
                continue  # Already caught by Check 4
            sk = skills_root / meta["skill_name"] / "SKILL.md"
            if not sk.is_file() or sk.stat().st_size < 100:
                sync_issues.append(f"missing_or_empty_skill:{slug}->{meta['skill_name']}")
            if receipts and (slug not in receipts or not receipts[slug].get("verified")):
                sync_issues.append(f"missing_verified_receipt:{slug}")
        checks["three_way_skill_and_receipt_sync"] = {
            "name": "论文 ↔ SKILL.md 复现手册 ↔ 已核验凭证三向闭环校验",
            "total": len(db_paper_slugs),
            "issues": sync_issues,
            "passed": len(sync_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 13 (Phase 42): Attack Coverage, Year Hygiene & URL Scheme Integrity
        # ------------------------------------------------------------------
        prov_issues: List[str] = []
        attacked_ciphers = {str(a["cipher_slug"]) for a in db_attacks}
        for s in sorted(db_cipher_slugs - attacked_ciphers):
            prov_issues.append(f"cipher_without_attack:{s}")
        for a in db_attacks:
            cs = str(a["cipher_slug"])
            var = str(a["variant"] or "")
            ayr = a["year"]
            src = str(a["source_slug"] or "")
            if ayr is None or not (1970 <= int(ayr) <= 2026):
                prov_issues.append(f"invalid_attack_year:{cs}/{var}:{ayr!r}")
            elif src in paper_year_map and abs(int(ayr) - int(paper_year_map[src])) > 3:
                prov_issues.append(
                    f"attack_paper_year_drift:{cs}/{var}({ayr})_vs_{src}({paper_year_map[src]})"
                )
        for r in db_papers:
            u = str(r["url"] or "").strip()
            if u and not u.startswith(("https://", "http://")):
                prov_issues.append(f"bad_paper_url_scheme:{r['slug']}:{u[:40]}")
        for s in std_list:
            u = str(s.get("url") or "").strip()
            if u and not u.startswith(("https://", "http://")):
                prov_issues.append(f"bad_std_url_scheme:{s.get('slug')}:{u[:40]}")
        checks["attack_provenance_and_year_hygiene"] = {
            "name": "全算法攻击覆盖率、攻防年份偏移与 URL 协议卫生校验",
            "total": len(db_cipher_slugs),
            "issues": prov_issues,
            "passed": len(prov_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 14 (Phase 42): BibTeX & Paper Knowledge Graph Sync Integrity
        # ------------------------------------------------------------------
        kg_bib_issues: List[str] = []
        bib_path = ROOT_DIR / "docs" / "bibliography.bib"
        if not bib_path.is_file():
            kg_bib_issues.append("missing_bibliography_bib")
        else:
            bib_txt = bib_path.read_text(encoding="utf-8")
            bib_entries = len(re.findall(r"(?m)^@\w+\{", bib_txt))
            if bib_entries != len(db_paper_slugs):
                kg_bib_issues.append(f"bibtex_count_mismatch:{bib_entries}!={len(db_paper_slugs)}")
        kg_path = DATA_DIR / "paper_knowledge_graph.json"
        if not kg_path.is_file():
            kg_bib_issues.append("missing_paper_knowledge_graph_json")
        else:
            kg_doc = json.loads(kg_path.read_text(encoding="utf-8"))
            kg_stats = kg_doc.get("stats") or {}
            kg_papers = int(kg_stats.get("total_papers") or 0)
            kg_cov = float(kg_stats.get("reproduction_coverage_pct") or 0.0)
            kg_iso = int(kg_stats.get("isolated_papers") or 0)
            if kg_papers != len(db_paper_slugs):
                kg_bib_issues.append(f"kg_paper_count_mismatch:{kg_papers}!={len(db_paper_slugs)}")
            if kg_cov < 100.0:
                kg_bib_issues.append(f"kg_repro_coverage_below_100:{kg_cov}")
            if kg_iso != 0:
                kg_bib_issues.append(f"kg_isolated_papers_nonzero:{kg_iso}")
        checks["bibtex_and_kg_sync_integrity"] = {
            "name": "BibTeX 文献库与论文知识图谱全量同步一致性校验",
            "total": len(db_paper_slugs),
            "issues": kg_bib_issues,
            "passed": len(kg_bib_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 15 (Phase 45): Semantic ePrint-vs-Journal Near-Duplicate Guard
        # ------------------------------------------------------------------
        _STOP = {
            "a", "an", "the", "of", "on", "in", "to", "for", "and", "with",
            "from", "by", "via", "using", "new", "improved", "section",
        }
        sem_rows = []
        for r in db_papers:
            slug = str(r["slug"])
            title = str(r["title"] or "")
            auth = str(r["authors"] or "")
            yr = int(r["year"] or 0)
            toks = {t for t in re.sub(r"[^a-z0-9]+", " ", title.lower()).split() if len(t) > 1 and t not in _STOP}
            first_part = re.split(r"[,;&]| and ", auth.strip())[0].strip()
            name_words = re.findall(r"[a-zA-Z]+", first_part)
            surname = name_words[-1].lower() if name_words else ""
            # Distinguish explicit section/variant numbers (e.g. "5.1" vs "5.2", "224" vs "256")
            num_sig = tuple(sorted(set(re.findall(r"\b\d+(?:\.\d+)?\b", title))))
            sem_rows.append((slug, yr, surname, toks, num_sig))

        sem_issues: List[str] = []
        for i in range(len(sem_rows)):
            s1, y1, fa1, k1, n1 = sem_rows[i]
            if not fa1 or len(k1) < 4:
                continue
            for j in range(i + 1, len(sem_rows)):
                s2, y2, fa2, k2, n2 = sem_rows[j]
                if fa1 != fa2 or abs(y1 - y2) > 1 or len(k2) < 4:
                    continue
                inter = len(k1 & k2)
                union = len(k1 | k2)
                cont = inter / min(len(k1), len(k2))
                jacc = inter / union if union else 0.0
                # If both share same first author, same/adjacent year, >=90% title token containment,
                # strong overall Jaccard (>=0.45) or both >=6 content tokens, and don't name distinct sections -> flag!
                if cont >= 0.90 and (jacc >= 0.45 or (len(k1) >= 6 and len(k2) >= 6)) and (n1 == n2 or not n1 or not n2):
                    sem_issues.append(f"semantic_near_dup:{s1}({y1})<->{s2}({y2}):cont={cont:.2f},jacc={jacc:.2f}")
        checks["semantic_eprint_journal_dedup"] = {
            "name": "同作者同年份 ePrint 预印本与期刊版语义近似去重守卫",
            "total": len(db_papers),
            "issues": sem_issues,
            "passed": len(sem_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 16 (Phase 49): Method Cards Completeness, Canonical Families & Zero-Isolated Full Platform Graph
        # ------------------------------------------------------------------
        from .. import graph as graph_lib

        plat_issues: List[str] = []
        canon_families = {
            "block", "stream", "hash", "aead", "mac", "permutation",
            "tweakable", "prf", "component",
        }
        for r in conn.execute("SELECT slug, family FROM ciphers").fetchall():
            fam = str(r["family"] or "").strip().lower()
            if fam not in canon_families:
                plat_issues.append(f"non_canonical_cipher_family:{r['slug']}={fam!r}")

        mc_rows = conn.execute("SELECT slug, status, spec_json FROM method_cards").fetchall()
        for r in mc_rows:
            if str(r["status"] or "") != "implemented":
                plat_issues.append(f"method_card_not_implemented:{r['slug']}={r['status']}")
            try:
                sp = json.loads(r["spec_json"] or "{}")
            except Exception:
                sp = {}
            if not isinstance(sp, dict) or len(sp) < 3:
                plat_issues.append(f"method_card_thin_spec:{r['slug']}")

        full_g = graph_lib.build(conn, include_evidence=False).to_dict(include_edges=False)
        full_iso = int(full_g["stats"].get("isolated", 0))
        if full_iso > 0:
            plat_issues.append(
                f"full_platform_graph_isolated_nodes:{full_iso} (sample={full_g['stats'].get('isolated_ids', [])[:5]})"
            )
        checks["platform_graph_and_method_card_integrity"] = {
            "name": "全方法卡可执行完整性、算法家族规范性与全平台图谱零孤立校验",
            "total": len(mc_rows),
            "full_graph_nodes": full_g["stats"]["nodes"],
            "full_graph_edges": full_g["stats"]["edges"],
            "full_graph_isolated": full_iso,
            "issues": plat_issues,
            "passed": len(plat_issues) == 0,
        }

        # ------------------------------------------------------------------
        # Check 17 (Phase 53): Abstract, Venue, Author & Attack-Round Hygiene
        # ------------------------------------------------------------------
        hyg_issues: List[str] = []
        _BAD_ABSTRACT_PATS = (
            "由 cryptarena 索引抽取",
            "人工整理的攻击来源",
            "openalex 自动检索",
            "需按原文复核",
            "仍需核验原文",
            "first, i must specially",
        )
        _BAD_VENUES = {
            "indexed source",
            "springer ebooks",
            "lecture notes in computer science",
            "hal",
            "unknown",
            "tbd",
        }
        for r in conn.execute(
            "SELECT slug, authors, venue, abstract FROM papers"
        ).fetchall():
            slug = str(r["slug"] or "")
            auth = str(r["authors"] or "").strip()
            ven = str(r["venue"] or "").strip()
            abstr = str(r["abstract"] or "").strip()
            if auth.lower() in ("et al.", "et al", "unknown", "tbd") or auth.lower().startswith("et al."):
                hyg_issues.append(f"placeholder_author_etal:{slug}={auth!r}")
            low_abs = abstr.lower()
            if len(abstr) < 30 or any(p in low_abs for p in _BAD_ABSTRACT_PATS):
                hyg_issues.append(f"placeholder_or_truncated_abstract:{slug}:len={len(abstr)}")
            if not ven or ven.startswith("DOI ") or ven.lower() in _BAD_VENUES:
                hyg_issues.append(f"raw_doi_or_placeholder_venue:{slug}={ven!r}")

        # Guard against bogus zero-round attacks or rounds_broken > total_rounds / dist > broken
        for r in conn.execute(
            "SELECT id, cipher_slug, rounds_broken, total_rounds, distinguisher_rounds FROM attacks"
        ).fetchall():
            rb = r["rounds_broken"]
            tr = r["total_rounds"]
            dr = r["distinguisher_rounds"]
            if rb == 0:
                hyg_issues.append(f"zero_rounds_broken:{r['cipher_slug']}:id={r['id']}")
            if isinstance(rb, (int, float)) and isinstance(tr, (int, float)) and tr > 0 and rb > tr:
                hyg_issues.append(f"rounds_broken_gt_total:{r['cipher_slug']}:{rb}>{tr}")
            if isinstance(dr, (int, float)) and isinstance(rb, (int, float)) and dr > rb:
                hyg_issues.append(f"dist_gt_broken:{r['cipher_slug']}:{dr}>{rb}")

        # Guard against duplicate titles among current/active standards
        seen_curr_std_titles: Dict[str, str] = {}
        for s in std_list:
            st = str(s.get("status") or "").lower()
            if st not in ("current", "active"):
                continue
            sid = str(s.get("slug") or "")
            nt = re.sub(r"[^a-z0-9]+", " ", str(s.get("title") or "").lower()).strip()
            if nt in seen_curr_std_titles:
                hyg_issues.append(f"duplicate_current_standard_title:{seen_curr_std_titles[nt]}=={sid}")
            elif nt:
                seen_curr_std_titles[nt] = sid

        # Guard all paper-* SKILL.md playbooks against stale placeholder strings or raw DOI venues
        _SKILL_STALE_PATS = (
            "由 CryptArena 索引抽取",
            "人工整理的攻击来源",
            "OpenAlex 自动检索",
            "First, I must specially",
            "for et al. (",
            "- **论文**：et al.,",
            "（DOI 10.",
            "（indexed source",
        )
        skills_root = KB_DIR / "skills"
        if skills_root.exists():
            for sk_file in sorted(skills_root.glob("paper-*/SKILL.md")):
                sk_txt = sk_file.read_text(encoding="utf-8", errors="ignore")
                for pat in _SKILL_STALE_PATS:
                    if pat in sk_txt:
                        hyg_issues.append(f"stale_skill_md:{sk_file.parent.name}:{pat}")
                        break

        checks["abstract_venue_author_and_round_hygiene"] = {
            "name": "文献摘要/真实会议期刊/非占位作者、SKILL.md 同步、零轮攻击与现行标准标题唯一性守卫",
            "total": len(db_papers),
            "issues": hyg_issues,
            "passed": len(hyg_issues) == 0,
        }

        total_issues = sum(len(c["issues"]) for c in checks.values())
        all_passed = all(c["passed"] for c in checks.values())
        return {
            "method": "kb_freshness_audit",
            "checks_total": len(checks),
            "checks_passed": sum(1 for c in checks.values() if c["passed"]),
            "total_issues": total_issues,
            "all_verified": all_passed,
            "verified": all_passed,
            "counts": {
                "ciphers": len(db_cipher_slugs),
                "standards": len(std_list),
                "papers": len(db_paper_slugs),
                "reproductions": len(repro_slugs),
                "attacks": len(db_attacks),
                "code_templates": len(tpl_list),
                "method_cards": len(mc_rows),
                "recent_papers_2024_2026": recent_papers,
                "recent_attacks_2024_2026": recent_attacks,
            },
            "checks": checks,
            "elapsed_seconds": round(time.perf_counter() - t0, 4),
            "model_boundary": (
                "Deterministic 17-point deep forensic offline audit across all YAML sources, "
                "SQLite KB, registered reference cipher implementations, capabilities matrix, "
                "method cards, SKILL.md playbooks, verified receipts, BibTeX bibliography, "
                "paper & full platform knowledge graphs (0 isolated), attack/paper year & round hygiene, "
                "non-placeholder abstracts/venues/authors, unique current standard titles, "
                "semantic ePrint-vs-Journal dedup, and runnable paper reproduction suite."
            ),
        }
    finally:
        if owned_conn:
            conn.close()
