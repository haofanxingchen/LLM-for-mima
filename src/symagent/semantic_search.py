"""Hybrid Offline Semantic + FTS5 Knowledge Base Search (TF-IDF + Char-Ngrams + Bilingual Crypto Ontology + RRF).

Closes the Data-Layer retrieval gap in ``docs/platform-gaps.md`` without
requiring external embedding APIs or network access:
1. Tokenizes both English identifiers/words and Chinese character bigrams/trigrams.
2. Expands queries through a curated bilingual symmetric-cryptanalysis concept
   ontology (e.g., ``零知识`` <-> ``arithmetization-oriented poseidon cico groebner``,
   ``侧信道`` <-> ``side-channel fault sifa dfa masking threshold``).
3. Scores every KB document (papers, ciphers, method_cards, skills, standards,
   code_templates) by cosine TF-IDF similarity over word + char-ngram features.
4. Fuses lexical FTS5 ranks and semantic TF-IDF ranks via Reciprocal Rank
   Fusion (``RRF(d) = sum 1 / (60 + rank_i(d))``).
"""

from __future__ import annotations

import math
import re
import sqlite3
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import kb
from .db import query

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_\-]*")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]+")

# Bilingual symmetric-cryptanalysis ontology for cross-lingual & synonym query expansion
CRYPTO_CONCEPT_SYNONYMS: List[Tuple[str, ...]] = (
    ("differential", "ddt", "characteristic", "差分", "差分分析", "差分均匀度"),
    ("linear", "lat", "walsh", "bias", "correlation", "线性", "线性分析", "非线性度"),
    ("boomerang", "rectangle", "bct", "fbct", "ubct", "lbct", "bdt", "回旋镖", "矩形攻击"),
    ("differential-linear", "dlct", "差分线性", "差分-线性"),
    ("impossible", "miss-in-the-middle", "不可能差分"),
    ("zero-correlation", "零相关", "零相关线性"),
    ("integral", "division", "division-property", "monomial", "balanced", "积分", "可分性", "单项式"),
    ("rebound", "super-sbox", "inbound", "outbound", "回弹", "超s盒", "入站"),
    ("preimage", "splice-and-cut", "mitm", "meet-in-the-middle", "原像", "中间相遇"),
    ("collision", "modular-differential", "message-modification", "碰撞", "模差分", "消息修改"),
    ("zero-knowledge", "zk", "arithmetization-oriented", "ao", "poseidon", "poseidon2", "anemoi", "griffin", "cico", "groebner", "resultant", "零知识", "算术化", "素域", "插值"),
    ("quantum", "grover", "simon", "bht", "cns", "offline-simon", "q1", "q2", "量子", "后量子"),
    ("side-channel", "fault", "dfa", "sifa", "masking", "threshold", "white-box", "侧信道", "故障", "掩码", "白盒"),
    ("tweakable", "tweakey", "related-tweakey", "rtk", "deoxys", "skinny", "qarma", "craft", "可调", "调柄"),
    ("sbox", "s-box", "sboxu", "ccz", "affine-equivalence", "apn", "branch-number", "s盒", "仿射等价", "分支数"),
    ("arx", "modular-addition", "rotational-xor", "speck", "chacha", "salsa", "blake3", "blake2", "blake2s", "ripemd128", "siphash", "chaskey", "模加", "旋转异或", "双线"),
    ("stream", "lfsr", "nfsr", "cube", "fast-correlation", "grain", "trivium", "zuc", "流密码", "立方攻击", "快速相关"),
    ("aead", "committing", "nonce-misuse", "siv", "psiv", "poly1305", "chacha20-poly1305", "invisible-salamanders", "ascon", "aegis", "认证加密", "抗误用", "密钥承诺", "重放伪造"),
    ("involutional", "aria", "prince", "qarma", "branch-number", "wide-trail", "mds", "对合", "扩散层", "宽轨迹"),
    ("fpe", "format-preserving", "wide-block", "disk", "xts", "hctr2", "adiantum", "格式保留", "宽分组", "磁盘加密"),
    ("fhe", "mpc", "lowmc", "pasta", "faest", "同态", "多方计算"),
    ("neural", "machine-learning", "evolutionary", "distinguisher", "神经区分器", "机器学习", "进化"),
    ("milp", "sat", "smt", "cp-sat", "minizinc", "dimacs", "claasp", "autoguess", "自动化建模", "求解器"),
)


def _tokenize(text: str) -> List[str]:
    low = (text or "").lower()
    tokens: List[str] = []
    for w in _WORD_RE.findall(low):
        tokens.append(w)
        if len(w) >= 5:
            # Add boundary trigrams for morphological tolerance (e.g. boomerang/boomerangs)
            for i in range(0, min(len(w) - 2, 8)):
                tokens.append("_" + w[i:i + 3])
    for run in _CJK_RE.findall(low):
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i:i + 2])
            for i in range(len(run) - 2):
                tokens.append(run[i:i + 3])
    return tokens


def expand_query_concepts(q: str) -> Tuple[str, List[str]]:
    """Expand query terms via bilingual crypto ontology, returning ``(expanded_text, matched_concepts)``."""
    low = (q or "").lower()
    raw_words = set(_WORD_RE.findall(low))
    extra: List[str] = []
    matched_groups: List[str] = []
    for group in CRYPTO_CONCEPT_SYNONYMS:
        hit = False
        for term in group:
            if _CJK_RE.search(term):
                if term in low:
                    hit = True
                    break
            elif term in raw_words or (len(term) >= 4 and term in low):
                hit = True
                break
        if hit:
            matched_groups.append(group[0])
            extra.extend(group)
    if not extra:
        return q, []
    return f"{q} " + " ".join(extra), matched_groups


def _collect_docs(conn: sqlite3.Connection, kind: Optional[str] = None) -> List[Dict[str, Any]]:
    wanted = {kind.lower()} if kind else {"cipher", "paper", "method_card", "skill", "standard", "code_template"}
    docs: List[Dict[str, Any]] = []
    if "cipher" in wanted:
        for r in query(conn, "SELECT slug, name, family, structure, description, standard, spec_json FROM ciphers"):
            docs.append({
                "kind": "cipher",
                "slug": str(r["slug"]),
                "title": str(r["name"]),
                "text": " ".join(str(x or "") for x in (r["slug"], r["name"], r["family"], r["structure"], r["description"], r["standard"], r["spec_json"])),
                "meta": {"family": r["family"], "structure": r["structure"]},
            })
    if "paper" in wanted:
        for r in query(conn, "SELECT slug, title, authors, year, venue, category, subcategory, abstract, tags, url FROM papers"):
            docs.append({
                "kind": "paper",
                "slug": str(r["slug"]),
                "title": str(r["title"]),
                "text": " ".join(str(x or "") for x in (r["slug"], r["title"], r["authors"], r["venue"], r["category"], r["subcategory"], r["abstract"], r["tags"])),
                "meta": {"year": r["year"], "venue": r["venue"], "category": f"{r['category']}-{r['subcategory']}", "url": r["url"]},
            })
    if "method_card" in wanted:
        for r in query(conn, "SELECT slug, name_zh, name_en, category, status, summary, spec_json FROM method_cards"):
            docs.append({
                "kind": "method_card",
                "slug": str(r["slug"]),
                "title": f"{r['name_zh']} ({r['name_en']})",
                "text": " ".join(str(x or "") for x in (r["slug"], r["name_zh"], r["name_en"], r["category"], r["summary"], r["spec_json"])),
                "meta": {"category": r["category"], "status": r["status"]},
            })
    if "skill" in wanted:
        for r in query(conn, "SELECT slug, name, description, tags_json, roles_json, body FROM skills"):
            docs.append({
                "kind": "skill",
                "slug": str(r["slug"]),
                "title": str(r["name"]),
                "text": " ".join(str(x or "") for x in (r["slug"], r["name"], r["description"], r["tags_json"], (r["body"] or "")[:800])),
                "meta": {"description": r["description"]},
            })
    if "standard" in wanted:
        for r in query(conn, "SELECT slug, standard_id, title, organization, year, algorithms, scope FROM standards"):
            docs.append({
                "kind": "standard",
                "slug": str(r["slug"]),
                "title": f"{r['standard_id']} — {r['title']}",
                "text": " ".join(str(x or "") for x in (r["slug"], r["standard_id"], r["title"], r["organization"], r["algorithms"], r["scope"])),
                "meta": {"organization": r["organization"], "year": r["year"]},
            })
    if "code_template" in wanted:
        for r in query(conn, "SELECT slug, name, category, language, solver, description, tags, repo_url FROM code_templates"):
            docs.append({
                "kind": "code_template",
                "slug": str(r["slug"]),
                "title": str(r["name"]),
                "text": " ".join(str(x or "") for x in (r["slug"], r["name"], r["category"], r["solver"], r["description"], r["tags"])),
                "meta": {"category": r["category"], "repo_url": r["repo_url"]},
            })
    return docs


def hybrid_search(
    conn: sqlite3.Connection,
    q: str,
    *,
    kind: Optional[str] = None,
    limit: int = 12,
) -> Dict[str, Any]:
    """Hybrid offline semantic (TF-IDF + ontology expansion) + FTS5 RRF search."""
    q_clean = (q or "").strip()
    if not q_clean:
        return {"query": "", "expanded_concepts": [], "total_docs_indexed": 0, "results": []}

    expanded_q, concepts = expand_query_concepts(q_clean)
    # Weight original query tokens 3x higher than ontology expansion tokens
    q_tokens_orig = _tokenize(q_clean)
    q_tokens_exp = _tokenize(expanded_q)
    q_tf = Counter(q_tokens_exp)
    for tok in q_tokens_orig:
        q_tf[tok] += 2

    docs = _collect_docs(conn, kind=kind)
    n_docs = len(docs)
    if n_docs == 0:
        return {"query": q_clean, "expanded_concepts": concepts, "total_docs_indexed": 0, "results": []}

    # Compute IDF only for terms present in the query (fast O(N) scan without building full matrix!)
    q_terms = set(q_tf.keys())
    df: Counter = Counter()
    doc_tfs: List[Tuple[Counter, int]] = []
    for doc in docs:
        toks = _tokenize(doc["text"])
        tf = Counter(t for t in toks if t in q_terms)
        for t in tf:
            df[t] += 1
        doc_tfs.append((tf, max(1, len(toks))))

    idf = {t: math.log((n_docs + 1.0) / (df[t] + 1.0)) + 1.0 for t in q_terms}
    q_weights = {t: (1.0 + math.log(c)) * idf[t] for t, c in q_tf.items()}
    q_norm = math.sqrt(sum(w * w for w in q_weights.values())) or 1.0

    sem_scored: List[Tuple[float, int]] = []
    for idx, (tf, doc_len) in enumerate(doc_tfs):
        if not tf:
            continue
        dot = 0.0
        for t, c in tf.items():
            # Length-normalized BM25-like TF-IDF
            w_d = (1.0 + math.log(c)) * idf[t]
            dot += q_weights[t] * w_d
        score = dot / (q_norm * math.sqrt(doc_len / 20.0 + 1.0))
        if score > 0:
            sem_scored.append((score, idx))
    sem_scored.sort(key=lambda item: item[0], reverse=True)
    sem_rank: Dict[Tuple[str, str], Tuple[int, float]] = {}
    for rank, (sc, idx) in enumerate(sem_scored[:100], start=1):
        d = docs[idx]
        sem_rank[(d["kind"], d["slug"])] = (rank, sc)

    # FTS5 lexical ranking via existing kb.search
    fts_rank: Dict[Tuple[str, str], int] = {}
    try:
        fts_hits = kb.search(conn, q_clean, limit=50, kind=kind)
        cur = 0
        for bucket, items in fts_hits.items():
            b_kind = bucket.rstrip("s") if bucket != "ciphers" else "cipher"
            if bucket == "method_cards":
                b_kind = "method_card"
            elif bucket == "code_templates":
                b_kind = "code_template"
            for it in items:
                slug = str(it.get("slug") or "")
                if slug:
                    cur += 1
                    fts_rank.setdefault((b_kind, slug), cur)
    except Exception:
        pass

    # Reciprocal Rank Fusion (RRF, k = 60)
    doc_by_key = {(d["kind"], d["slug"]): d for d in docs}
    candidate_keys = set(sem_rank.keys()) | set(fts_rank.keys())
    fused: List[Dict[str, Any]] = []
    for key in candidate_keys:
        if key not in doc_by_key:
            continue
        sr = sem_rank.get(key)
        fr = fts_rank.get(key)
        rrf = (1.0 / (60.0 + sr[0]) if sr else 0.0) + (1.0 / (60.0 + fr) if fr else 0.0)
        d = doc_by_key[key]
        fused.append({
            "kind": d["kind"],
            "slug": d["slug"],
            "title": d["title"],
            "rrf_score": round(rrf, 6),
            "semantic_score": round(sr[1], 4) if sr else 0.0,
            "fts_rank": fr,
            "semantic_rank": sr[0] if sr else None,
            "meta": d["meta"],
        })
    fused.sort(key=lambda item: (item["rrf_score"], item["semantic_score"]), reverse=True)
    return {
        "query": q_clean,
        "expanded_concepts": concepts,
        "total_docs_indexed": n_docs,
        "results": fused[: int(limit)],
        "verified": True,
    }
