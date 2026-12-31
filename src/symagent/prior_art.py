"""Autonomous Research Prior-Art Lookup & Feasibility Gate (Wave-20).

Before (and during) any cryptanalysis research session — whether initiated from
the ReAct Agent, Copilot, Multi-Role Team, Research Campaign, Long-Horizon
Mission, CLI, Web UI (/research-gate), or MCP Server — this module answers
two critical scientific questions:

1. **Has someone already done this?** (自主查资料与查重)
   - Searches local verified KB (356 ciphers, 691 verified attacks, 1,050
     unique papers, 245 standards, 15 full-text PDFs) via exact SQL + hybrid
     semantic/FTS5 search.
   - Concurrently queries live public academic databases (IACR ePrint,
     OpenAlex, Crossref, arXiv, DBLP) with bounded timeouts, extracts claimed
     round numbers & attack types from titles/abstracts, flags newly discovered
     papers not yet in the local KB, and optionally captures them as unverified
     drafts into ``kb/literature/inbox.yaml``.
   - Checks internal history (``experiments``, ``research_memory``,
     ``long_horizon_attempts``, and bounded ``living_memory`` GRAVEYARD) to
     prevent repeating dead ends or already-completed runs.

2. **Is it meaningful & worthwhile to pursue?** (科研价值与可行性评估)
   - Evaluates 5 transparent, explainable dimensions (0–100 each):
     originality headroom, scientific significance (security margin & standard
     status), method gap, platform tooling feasibility, and internal dedup.
   - Emits an honest verdict (``GO_HIGH_VALUE``, ``GO_INCREMENTAL``,
     ``PIVOT_RECOMMENDED``, ``BASELINE_ONLY``, ``STOP_ALREADY_BROKEN``) plus
     concrete pivot suggestions (unexplored attack angles, round thresholds,
     and 2024–2026 frontier peer ciphers).

Scientific boundary:
   Automated local + online prior-art scans reduce duplication risk and help
   prioritize research effort, **never** constituting a formal novelty proof.
   Gracefully degrades to ``offline_kb_only`` whenever network access is
   disabled or unavailable.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import capabilities, kb, literature, living_memory, long_horizon, memory, semantic_search
from .db import jdump, jload, query, query_one, utcnow

# ---------------------------------------------------------------------------
# Constants & Canonical Taxonomy
# ---------------------------------------------------------------------------

ONLINE_SOURCES: List[Tuple[str, Callable[..., List[Dict[str, Any]]]]] = [
    ("eprint", literature.search_eprint),
    ("openalex", literature.search_openalex),
    ("crossref", literature.search_crossref),
    ("arxiv", literature.search_arxiv),
    ("dblp", literature.search_dblp),
]

# Legacy / practically full-round broken or formally deprecated primitives
DEPRECATED_OR_BROKEN_SLUGS = {
    "des", "des-cbc", "des-ctr", "3des", "3des-cbc", "md2", "md4", "md5",
    "sha1", "rc2", "rc4", "feal", "tea", "aes-ff3-1", "a5-1", "a5-2",
    "skipjack", "misty1", "kasumi", "kasumi-f9", "pkcs1", "desx",
}

METHOD_PATTERNS: List[Tuple[str, Tuple[str, ...]]] = [
    ("impossible-differential", ("impossible differential", "impossible-differential", "不可能差分")),
    ("zero-correlation", ("zero-correlation", "zero correlation", "零相关")),
    ("differential-linear", ("differential-linear", "differential linear", "dlct", "差分-线性", "差分线性")),
    ("boomerang", ("boomerang", "bct", "fbct", "rectangle", "sandwich", "回旋镖", "矩形攻击", "三明治")),
    ("integral", ("integral", "division property", "division-property", "higher-order", "高阶差分", "积分", "可分性")),
    ("cube", ("cube", "conditional cube", "superpoly", "立方", "超多项式")),
    ("algebraic", ("algebraic", "gröbner", "groebner", "cico", "xl ", "anf", "sat algebraic", "代数攻击", "素域")),
    ("mitm", ("meet-in-the-middle", "mitm", "splice-and-cut", "中间相遇")),
    ("biclique", ("biclique", "双团")),
    ("rebound", ("rebound", "super-sbox", "回弹", "超级s盒")),
    ("slide", ("slide attack", "slide", "self-similarity", "滑移")),
    ("invariant", ("invariant subspace", "nonlinear invariant", "subspace trail", "不变子空间", "非线性不变量")),
    ("key-recovery", ("key recovery", "key-recovery", "密钥恢复")),
    ("committing", ("committing", "invisible salamander", "key commitment", "密钥承诺")),
    ("forgery", ("forgery", "nonce reuse", "nonce-reuse", "forbidden attack", "伪造", "重用")),
    ("quantum", ("quantum", "grover", "simon", "maxdepth", "量子")),
    ("side-channel", ("side-channel", "cpa", "dpa", "tvla", "masking", "power", "侧信道", "掩码", "功耗")),
    ("fault", ("fault", "dfa", "sifa", "故障注入", "故障攻击")),
    ("collision", ("collision", "semi-free-start", "碰撞")),
    ("preimage", ("preimage", "second-preimage", "herding", "原像", "放牧")),
    ("linear", ("linear hull", "linear-hull", "linear cryptanalysis", "linear trail", "线性壳", "线性分析", "线性特征", "线性攻击", "线性")),
    ("differential", ("differential hull", "differential-hull", "differential cryptanalysis", "differential trail", "差分壳", "差分分析", "差分特征", "差分攻击", "差分")),
]

MODEL_PATTERNS: List[Tuple[str, Tuple[str, ...]]] = [
    ("related-key", ("related-key", "related key", "related-tweakey", "rtk", "相关密钥", "相关调柄")),
    ("weak-key", ("weak-key", "weak key", "弱密钥")),
    ("nonce-misuse", ("nonce-misuse", "nonce misuse", "nonce-reuse", "nonce reuse", "nonce重用", "nonce 误用")),
    ("committing", ("committing", "multi-key", "密钥承诺", "多密钥")),
    ("known-key", ("known-key", "known key", "chosen-key", "已知密钥", "选择密钥")),
    ("quantum", ("quantum", "q2", "grover", "simon", "量子")),
    ("single-key", ("single-key", "single key", "单密钥", "标准模型")),
]

FAMILY_EXPLORATION_METHODS: Dict[str, List[str]] = {
    "block": ["differential", "linear", "impossible-differential", "zero-correlation", "boomerang", "differential-linear", "integral", "mitm", "invariant"],
    "aead": ["differential", "differential-linear", "cube", "integral", "forgery", "committing", "quantum"],
    "hash": ["collision", "preimage", "rebound", "integral", "algebraic", "quantum"],
    "stream": ["differential-linear", "cube", "algebraic", "linear", "quantum"],
    "permutation": ["rebound", "integral", "algebraic", "differential", "zero-correlation", "cube"],
    "mac": ["forgery", "differential-linear", "collision", "quantum"],
    "xof": ["collision", "preimage", "integral", "algebraic", "quantum"],
    "kdf": ["forgery", "preimage", "quantum"],
}

FRONTIER_PEER_CIPHERS: Dict[str, List[str]] = {
    "block": ["hctr2", "qarmav2", "deoxys-bc", "warp", "skinny", "forkskinny", "craft", "gift"],
    "aead": ["ascon-aead128", "aegis-128x2", "rocca", "schwaemm", "romulus", "aes-gcm-siv"],
    "hash": ["neptune", "poseidon2", "anemoi", "monolith", "ascon-hash256", "blake3"],
    "permutation": ["neptune", "ciminion", "ascon", "xoodoo", "sparkle", "gimli"],
    "stream": ["chacha20", "snow-v", "zuc-256", "grain-128aead"],
    "mac": ["kmac128", "ascon-mac", "chaskey", "poly1305"],
}

VERDICT_META: Dict[str, Dict[str, str]] = {
    "GO_HIGH_VALUE": {
        "label_zh": "强烈建议推进（高价值研究空白）",
        "tone": "good",
        "action": "go",
    },
    "GO_INCREMENTAL": {
        "label_zh": "值得立项推进（有明确增量空间）",
        "tone": "info",
        "action": "go",
    },
    "PIVOT_RECOMMENDED": {
        "label_zh": "建议调整方向（重复风险高或已有较强覆盖）",
        "tone": "warn",
        "action": "pivot",
    },
    "BASELINE_ONLY": {
        "label_zh": "仅适合作为复现/教学基线（低于已知前沿）",
        "tone": "warn",
        "action": "baseline",
    },
    "STOP_ALREADY_BROKEN": {
        "label_zh": "不建议新攻防立项（原语已全轮攻破或正式弃用）",
        "tone": "bad",
        "action": "stop",
    },
}

_CIPHER_EXTRA_ALIASES: Dict[str, str] = {
    "aes-128": "aes", "aes128": "aes", "rijndael": "aes",
    "speck32": "speck", "speck32/64": "speck", "speck64": "speck",
    "simon32": "simon", "simon32/64": "simon", "simon64": "simon",
    "present-80": "present", "present80": "present",
    "gift-64": "gift", "gift64": "gift", "gift-128": "gift",
    "skinny-64": "skinny", "skinny-128": "skinny", "skinny64": "skinny",
    "midori-64": "midori", "midori64": "midori",
    "sha-256": "sha256", "sha-2": "sha256", "sha-1": "sha1", "sha-3": "sha3",
    "poseidon": "poseidon2", "aegis128x2": "aegis-128x2", "aegis-128l": "aegis",
    "ascon-128": "ascon", "ascon128": "ascon", "祖冲之": "zuc",
    "schwaemm256": "schwaemm", "schwaemm256-128": "schwaemm",
    "ff3-1": "aes-ff3-1", "ff1": "aes-ff1", "deoxys": "deoxys-bc",
}


# ---------------------------------------------------------------------------
# Database Persistence
# ---------------------------------------------------------------------------

def ensure_table(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS research_prior_art_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            goal TEXT NOT NULL,
            cipher_slug TEXT,
            method TEXT,
            target_rounds INTEGER,
            attack_model TEXT,
            verdict TEXT NOT NULL,
            overall_score REAL NOT NULL,
            online_status TEXT NOT NULL,
            local_best_rounds INTEGER,
            online_max_rounds INTEGER,
            online_hits_count INTEGER NOT NULL DEFAULT 0,
            new_papers_count INTEGER NOT NULL DEFAULT 0,
            report_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_prior_art_cipher_method
            ON research_prior_art_checks(cipher_slug, method, created_at DESC);
        """
    )
    conn.commit()


def list_recent_checks(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    ensure_table(conn)
    rows = query(
        conn,
        "SELECT id, goal, cipher_slug, method, target_rounds, attack_model, verdict, "
        "overall_score, online_status, local_best_rounds, online_max_rounds, "
        "online_hits_count, new_papers_count, created_at "
        "FROM research_prior_art_checks ORDER BY id DESC LIMIT ?",
        (max(1, min(100, int(limit))),),
    )
    out = []
    for r in rows:
        item = dict(r)
        meta = VERDICT_META.get(str(item.get("verdict") or ""), {})
        item["verdict_label_zh"] = meta.get("label_zh", item.get("verdict"))
        item["verdict_tone"] = meta.get("tone", "info")
        out.append(item)
    return out


def get_check(conn: sqlite3.Connection, check_id: int) -> Optional[Dict[str, Any]]:
    ensure_table(conn)
    row = query_one(conn, "SELECT * FROM research_prior_art_checks WHERE id=?", (int(check_id),))
    if not row:
        return None
    item = dict(row)
    item["report"] = jload(item.pop("report_json", None), {}) or {}
    return item


# ---------------------------------------------------------------------------
# Target Parsing & Round Extraction
# ---------------------------------------------------------------------------

def _extract_cipher_slug(conn: sqlite3.Connection, text: str) -> Optional[str]:
    low = (text or "").lower()
    if not low.strip():
        return None

    best: Optional[Tuple[int, str]] = None
    # Check explicit extra aliases first (longest wins)
    for alias, slug in _CIPHER_EXTRA_ALIASES.items():
        if alias not in low:
            continue
        is_cjk = any("\u4e00" <= ch <= "\u9fff" for ch in alias)
        matched = (alias in low) if is_cjk else bool(re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", low))
        if matched and query_one(conn, "SELECT 1 FROM ciphers WHERE slug=?", (slug,)):
            cand = (len(alias) + 1, slug)
            if best is None or cand[0] > best[0]:
                best = cand

    for row in query(conn, "SELECT slug, name FROM ciphers"):
        slug = str(row["slug"])
        for candidate in (slug, str(row["name"] or "")):
            clow = candidate.lower().strip()
            if len(clow) < 3 or clow not in low:
                continue
            if re.search(rf"(?<![a-z0-9]){re.escape(clow)}(?![a-z0-9])", low):
                score = len(clow)
                if best is None or score > best[0]:
                    best = (score, slug)
    return best[1] if best else None


def _extract_method(text: str) -> Optional[str]:
    low = (text or "").lower()
    for canonical, kws in METHOD_PATTERNS:
        if any(kw in low for kw in kws):
            return canonical
    return None


def _extract_model(text: str) -> str:
    low = (text or "").lower()
    for canonical, kws in MODEL_PATTERNS:
        if any(kw in low for kw in kws):
            return canonical
    return "single-key"


def extract_rounds_from_text(text: str) -> List[int]:
    """Extract plausible round counts from English or Chinese research titles/prompts."""
    if not text:
        return []
    found: List[int] = []
    patterns = [
        r"(?<![0-9a-zA-Z])(\d{1,3})\s*(?:轮|回)",
        r"(?<![0-9a-zA-Z])(\d{1,3})\s*[-\s]?(?:rounds?|r)(?![a-zA-Z0-9])",
        r"(?:on|of|against|to)\s+(\d{1,3})\s*[-\s]?round",
    ]
    for pat in patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            try:
                val = int(m.group(1))
            except ValueError:
                continue
            # Filter out years / bit widths / implausible values (e.g., 2025r or 0)
            if 1 <= val <= 512 and val not in (128, 192, 256, 384, 512):
                found.append(val)
    return sorted(set(found))


def parse_research_target(
    conn: sqlite3.Connection,
    goal: str,
    *,
    cipher: Optional[str] = None,
    method: Optional[str] = None,
    target_rounds: Optional[int] = None,
    attack_model: Optional[str] = None,
) -> Dict[str, Any]:
    """Normalize explicit arguments + natural-language goal into structured target fields."""
    cslug: Optional[str] = None
    if cipher:
        raw_c = str(cipher).strip().lower()
        raw_c = _CIPHER_EXTRA_ALIASES.get(raw_c, raw_c)
        if query_one(conn, "SELECT 1 FROM ciphers WHERE slug=?", (raw_c,)):
            cslug = raw_c
        else:
            cslug = _extract_cipher_slug(conn, raw_c) or raw_c
    else:
        cslug = _extract_cipher_slug(conn, goal)

    meth = str(method).strip().lower() if method else _extract_method(goal)
    if meth in ("diff", "differential-hull"):
        meth = "differential"
    elif meth in ("lin", "linear-hull"):
        meth = "linear"
    elif meth in ("dl", "diff-linear"):
        meth = "differential-linear"
    elif meth in ("id", "impossible"):
        meth = "impossible-differential"
    elif meth in ("zc", "zero-correlation-linear"):
        meth = "zero-correlation"

    rounds = int(target_rounds) if target_rounds is not None else None
    if rounds is None:
        extracted = extract_rounds_from_text(goal)
        if extracted:
            rounds = max(extracted)

    model = str(attack_model).strip().lower() if attack_model else _extract_model(goal)
    explicit_baseline = any(
        w in (goal or "").lower()
        for w in ("复现", "教学", "基线", "对照", "baseline", "reproduce", "reproduction", "benchmark", "tutorial")
    )
    return {
        "goal": (goal or "").strip(),
        "cipher_slug": cslug,
        "method": meth,
        "target_rounds": rounds,
        "attack_model": model,
        "explicit_baseline": explicit_baseline,
    }


# ---------------------------------------------------------------------------
# Live Multi-Source Online Literature Search + Local KB Deduplication
# ---------------------------------------------------------------------------

def _canonical_paper_ids(url: str) -> set[str]:
    low = (url or "").strip().lower()
    ids: set[str] = set()
    m = re.search(r"eprint\.iacr\.org/(\d{4}/\d+)", low)
    if m:
        ids.add(f"eprint:{m.group(1)}")
    m = re.search(r"arxiv\.org/(?:abs|pdf)/(\d{4}\.\d{4,5})", low)
    if m:
        ids.add(f"arxiv:{m.group(1)}")
    m = re.search(r"(10\.\d{4,9}/[^\s?#]+)", low)
    if m:
        ids.add(f"doi:{m.group(1).rstrip('.')}")
    return ids


def _local_kb_paper_fingerprints(conn: sqlite3.Connection) -> Tuple[set[str], set[str], set[str]]:
    titles: set[str] = set()
    urls: set[str] = set()
    cids: set[str] = set()
    for row in query(conn, "SELECT title, url FROM papers"):
        t = literature._norm_title(str(row["title"] or ""))
        if t:
            titles.add(t)
        u = literature._norm_url(str(row["url"] or ""))
        if u:
            urls.add(u)
            cids.update(_canonical_paper_ids(u))
    return titles, urls, cids


def _matches_cipher_strict(entry: Dict[str, Any], cipher_name: str, cipher_slug: Optional[str]) -> bool:
    """Prevent English common words ('present', 'led', 'tea', 'gift', 'craft', 'prince')
    from pulling unrelated non-crypto papers."""
    if not cipher_slug:
        return True
    title = str(entry.get("title") or "")
    abstract = str(entry.get("abstract") or "")
    combined = f"{title} {abstract}"
    common_english = {"present", "led", "tea", "gift", "craft", "prince", "warp", "grain", "rabbit", "tiger", "seed", "aria", "pasta", "neptune", "elephant", "photon", "skinny", "sparkle", "mantis", "chaskey", "monolith"}
    candidates = {cipher_slug}
    if cipher_name:
        base_name = re.split(r"[\s(/]", cipher_name.strip())[0]
        if len(base_name) >= 3:
            candidates.add(base_name)
    for cand in candidates:
        if cand.lower() in common_english:
            # Require uppercase/TitleCase appearance OR strong crypto co-occurrence
            if re.search(rf"(?<![A-Za-z0-9]){re.escape(cand.upper())}(?![A-Za-z0-9])", combined):
                return True
            if re.search(rf"(?<![A-Za-z0-9]){re.escape(cand)}(?![A-Za-z0-9])", combined, re.IGNORECASE):
                if any(w in combined.lower() for w in ("cipher", "cryptanalysis", "s-box", "sbox", "round", "aead", "permutation", "block", "hash")):
                    return True
        else:
            if re.search(rf"(?<![A-Za-z0-9]){re.escape(cand)}(?![A-Za-z0-9])", combined, re.IGNORECASE):
                return True
    return False


def _build_online_queries(
    goal: str,
    cipher_name: Optional[str],
    cipher_slug: Optional[str],
    method: Optional[str],
) -> List[str]:
    queries: List[str] = []
    c_label = ""
    if cipher_name:
        # Clean parentheticals like "AES (Rijndael)" -> "AES"
        c_label = re.sub(r"\s*\([^)]*\)", "", cipher_name).strip()
    elif cipher_slug:
        c_label = cipher_slug.upper() if len(cipher_slug) <= 6 else cipher_slug

    m_label = (method or "").replace("-", " ").strip()
    if c_label and m_label:
        queries.append(f"{c_label} {m_label} cryptanalysis")
        queries.append(f"{c_label} {m_label}")
    elif c_label:
        queries.append(f"{c_label} cryptanalysis")
        queries.append(f"{c_label} cipher attack")
    elif m_label:
        queries.append(f"{m_label} symmetric cryptanalysis")
    else:
        eng = " ".join(re.findall(r"[A-Za-z0-9_-]{3,}", goal))[:80].strip()
        queries.append(f"{eng} cryptanalysis" if eng else "symmetric cryptanalysis")
    # Deduplicate while preserving order
    seen: set[str] = set()
    out: List[str] = []
    for q in queries:
        k = q.lower().strip()
        if k and k not in seen:
            seen.add(k)
            out.append(q.strip())
    return out[:2]


def _append_new_drafts(
    new_hits: List[Dict[str, Any]],
    *,
    inbox_path: Optional[Path] = None,
    max_drafts: int = 5,
) -> Dict[str, Any]:
    """Append newly discovered online papers to kb/literature/inbox.yaml as unverified drafts."""
    target = inbox_path or literature.INBOX_PATH
    existing_slugs, existing_urls, existing_titles = literature._existing_index()
    inbox_papers = literature._load_papers(target)
    for p in inbox_papers:
        if p.get("slug"):
            existing_slugs.add(str(p["slug"]))
        if p.get("url"):
            existing_urls.add(literature._norm_url(str(p["url"])))
        if p.get("title"):
            existing_titles.add(literature._norm_title(str(p["title"])))

    added: List[Dict[str, Any]] = []
    for hit in new_hits:
        if len(added) >= max_drafts:
            break
        title = str(hit.get("title") or "").strip()
        url = str(hit.get("url") or "").strip()
        if not title:
            continue
        nt = literature._norm_title(title)
        nu = literature._norm_url(url) if url else ""
        if nt in existing_titles or (nu and nu in existing_urls):
            continue
        src = str(hit.get("source") or "online")
        slug = f"{src}-{literature._slugify(title, 70)}"
        suffix = 1
        base = slug
        while slug in existing_slugs:
            suffix += 1
            slug = f"{base}-{suffix}"
        entry = literature._api_entry(
            src,
            title=title,
            authors=str(hit.get("authors") or ""),
            year=hit.get("year"),
            venue=str(hit.get("venue") or ""),
            url=url,
            abstract=str(hit.get("abstract") or ""),
            tags=["prior-art-auto"],
            slug=slug,
            notes="由 SymAgent 研究立项自主查重雷达自动发现并暂存草稿；需人工审核后决定是否转正。",
        )
        inbox_papers.append(entry)
        existing_slugs.add(slug)
        existing_titles.add(nt)
        if nu:
            existing_urls.add(nu)
        added.append({"slug": slug, "title": title, "year": hit.get("year"), "url": url})

    if added:
        literature._write_papers(target, inbox_papers)
    return {"added_count": len(added), "added": added, "inbox_path": str(target)}


def search_online_literature(
    conn: Optional[sqlite3.Connection],
    query_text: str,
    *,
    cipher_name: Optional[str] = None,
    cipher_slug: Optional[str] = None,
    method: Optional[str] = None,
    since: str = "2018-01-01",
    limit_per_source: int = 5,
    max_results: int = 12,
    timeout_seconds: float = 10.0,
    sources: Optional[Sequence[Tuple[str, Callable[..., List[Dict[str, Any]]]]]] = None,
    auto_ingest_drafts: bool = False,
    inbox_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Query public academic literature APIs concurrently, extract round claims,
    deduplicate against the local 1,050-paper KB, and gracefully tolerate offline errors."""
    t0 = time.perf_counter()
    active_sources = list(sources) if sources is not None else list(ONLINE_SOURCES)
    queries = _build_online_queries(query_text, cipher_name, cipher_slug, method)
    local_titles, local_urls, local_cids = _local_kb_paper_fingerprints(conn) if conn is not None else (set(), set(), set())

    def _query_one_source(src_name: str, fn: Callable[..., List[Dict[str, Any]]]) -> Dict[str, Any]:
        hits: List[Dict[str, Any]] = []
        errs: List[str] = []
        for q in queries:
            try:
                raw = fn(q, limit=max(1, min(10, int(limit_per_source))), since=since)
                for e in raw or []:
                    if not literature._looks_crypto(e):
                        continue
                    if not _matches_cipher_strict(e, cipher_name or "", cipher_slug):
                        continue
                    title = str(e.get("title") or "").strip()
                    if not title:
                        continue
                    abstract = str(e.get("abstract") or "")
                    rounds_found = extract_rounds_from_text(f"{title} {abstract[:500]}")
                    url = str(e.get("url") or "").strip()
                    nt = literature._norm_title(title)
                    nu = literature._norm_url(url) if url else ""
                    ecids = _canonical_paper_ids(url)
                    in_kb = bool((nt and nt in local_titles) or (nu and nu in local_urls) or (ecids & local_cids))
                    hits.append({
                        "source": src_name,
                        "query": q,
                        "title": title,
                        "authors": str(e.get("authors") or "")[:200],
                        "year": e.get("year"),
                        "venue": str(e.get("venue") or ""),
                        "url": url,
                        "abstract": abstract[:500],
                        "claimed_rounds": rounds_found,
                        "max_claimed_rounds": max(rounds_found) if rounds_found else None,
                        "in_local_kb": in_kb,
                    })
            except Exception as exc:
                errs.append(f"{q}: {type(exc).__name__}: {exc}")
        return {"source": src_name, "hits": hits, "errors": errs, "ok": len(errs) == 0}

    source_status: Dict[str, Any] = {}
    all_hits: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(active_sources)))
    futures = {pool.submit(_query_one_source, name, fn): name for name, fn in active_sources}
    try:
        done, not_done = concurrent.futures.wait(futures.keys(), timeout=max(1.0, float(timeout_seconds)))
        for fut in done:
            src_name = futures[fut]
            try:
                res = fut.result()
                source_status[src_name] = {"ok": res["ok"], "hits": len(res["hits"])}
                all_hits.extend(res["hits"])
                for err in res["errors"]:
                    errors.append({"source": src_name, "error": err})
            except Exception as exc:
                source_status[src_name] = {"ok": False, "hits": 0}
                errors.append({"source": src_name, "error": f"{type(exc).__name__}: {exc}"})
        for fut in not_done:
            src_name = futures[fut]
            fut.cancel()
            source_status[src_name] = {"ok": False, "hits": 0, "timeout": True}
            errors.append({"source": src_name, "error": f"timeout>{timeout_seconds}s"})
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    # Deduplicate across sources, keeping richest record (with abstract/year/url)
    dedup_map: Dict[str, Dict[str, Any]] = {}
    for h in all_hits:
        key = literature._norm_title(h["title"])
        if not key:
            continue
        prev = dedup_map.get(key)
        if prev is None:
            dedup_map[key] = dict(h)
        else:
            if len(h.get("abstract") or "") > len(prev.get("abstract") or ""):
                prev["abstract"] = h["abstract"]
            if not prev.get("url") and h.get("url"):
                prev["url"] = h["url"]
            if not prev.get("year") and h.get("year"):
                prev["year"] = h["year"]
            prev["claimed_rounds"] = sorted(set(prev.get("claimed_rounds") or []) | set(h.get("claimed_rounds") or []))
            prev["max_claimed_rounds"] = max(prev["claimed_rounds"]) if prev["claimed_rounds"] else None
            prev["in_local_kb"] = bool(prev.get("in_local_kb") or h.get("in_local_kb"))

    deduped = list(dedup_map.values())
    deduped.sort(
        key=lambda x: (
            1 if x.get("max_claimed_rounds") else 0,
            int(x.get("year") or 0),
            len(x.get("abstract") or ""),
        ),
        reverse=True,
    )
    trimmed = deduped[: max(1, int(max_results))]
    new_not_in_kb = [h for h in trimmed if not h.get("in_local_kb")]
    online_rounds = [int(h["max_claimed_rounds"]) for h in trimmed if h.get("max_claimed_rounds")]
    sources_ok = sum(1 for v in source_status.values() if v.get("ok"))

    if sources_ok >= 3:
        online_status = "live"
    elif sources_ok >= 1:
        online_status = "partial"
    else:
        online_status = "offline_kb_only"

    draft_ingest: Optional[Dict[str, Any]] = None
    if auto_ingest_drafts and new_not_in_kb:
        try:
            draft_ingest = _append_new_drafts(new_not_in_kb, inbox_path=inbox_path, max_drafts=5)
        except Exception as exc:
            draft_ingest = {"added_count": 0, "error": str(exc)}

    return {
        "queries": queries,
        "since": since,
        "online_status": online_status,
        "sources_total": len(active_sources),
        "sources_ok": sources_ok,
        "sources": source_status,
        "hit_count": len(deduped),
        "hits": trimmed,
        "new_not_in_kb_count": len(new_not_in_kb),
        "new_not_in_kb": new_not_in_kb[:8],
        "max_claimed_rounds": max(online_rounds) if online_rounds else None,
        "draft_ingest": draft_ingest,
        "errors": errors[:10],
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }


# ---------------------------------------------------------------------------
# Local KB, Internal Memory & Tooling Layers
# ---------------------------------------------------------------------------

def _attack_type_matches(record_type: str, target_method: Optional[str]) -> bool:
    if not target_method:
        return False
    rt = (record_type or "").lower().strip()
    tm = target_method.lower().strip()
    if rt == tm:
        return True
    if tm == "differential":
        return rt in ("differential", "truncated-differential", "differential-hull", "rx-differential")
    if tm == "linear":
        return rt in ("linear", "linear-hull", "multidimensional-linear", "linear-keystream-bias")
    if tm == "impossible-differential":
        return "impossible" in rt
    if tm == "zero-correlation":
        return "zero-correlation" in rt or "zero_correlation" in rt
    if tm == "differential-linear":
        return "differential-linear" in rt or rt == "dl"
    if tm == "boomerang":
        return any(k in rt for k in ("boomerang", "rectangle", "sandwich"))
    if tm == "integral":
        return any(k in rt for k in ("integral", "division", "zero-sum", "higher-order"))
    if tm == "cube":
        return "cube" in rt
    if tm == "algebraic":
        return any(k in rt for k in ("algebraic", "groebner", "cico", "interpolation"))
    if tm == "mitm":
        return "mitm" in rt or "meet-in-the-middle" in rt
    if tm == "rebound":
        return "rebound" in rt
    if tm == "invariant":
        return "invariant" in rt or "subspace" in rt
    if tm == "committing":
        return "commit" in rt
    if tm == "forgery":
        return "forgery" in rt or "nonce" in rt
    if tm == "quantum":
        return "quantum" in rt or "grover" in rt or "simon" in rt
    return tm in rt


def _inspect_local_kb(
    conn: sqlite3.Connection,
    goal: str,
    cipher_slug: Optional[str],
    method: Optional[str],
) -> Dict[str, Any]:
    cipher_info: Optional[Dict[str, Any]] = None
    frontier: Optional[Dict[str, Any]] = None
    same_method_attacks: List[Dict[str, Any]] = []
    standards: List[Dict[str, Any]] = []
    is_deprecated = False
    is_full_broken_standard = False
    math_margin_pct: Optional[float] = None
    covered_methods: set[str] = set()

    if cipher_slug:
        row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (cipher_slug,))
        if row:
            cipher_info = dict(row)
            try:
                frontier = long_horizon.get_cipher_attack_frontier(conn, cipher_slug)
            except Exception:
                frontier = None
            try:
                standards = kb.standards_for_cipher(conn, cipher_slug, str(row["name"] or cipher_slug))
            except Exception:
                standards = []

            all_attacks = [
                dict(r)
                for r in query(
                    conn,
                    "SELECT a.*, p.title AS source_title, p.year AS source_year, p.url AS source_url "
                    "FROM attacks a LEFT JOIN papers p ON p.slug = a.source_slug "
                    "WHERE a.cipher_slug=? "
                    "ORDER BY COALESCE(a.rounds_broken, a.distinguisher_rounds, 0) DESC, COALESCE(a.year, 0) DESC",
                    (cipher_slug,),
                )
            ]
            for a in all_attacks:
                at = str(a.get("attack_type") or "").lower()
                for canon, _ in METHOD_PATTERNS:
                    if _attack_type_matches(at, canon):
                        covered_methods.add(canon)
                if method and _attack_type_matches(at, method):
                    same_method_attacks.append(a)

            # Check deprecated status
            if cipher_slug in DEPRECATED_OR_BROKEN_SLUGS:
                is_deprecated = True
            elif standards:
                statuses = {str(s.get("status") or "").lower() for s in standards}
                if statuses and statuses.issubset({"deprecated", "legacy", "withdrawn", "superseded", "broken"}):
                    is_deprecated = True

            # Check practical full-round mathematical break under standard model
            # (strictly excluding physical side-channel/fault, mode birthday bounds,
            # unkeyed zero-sum, biclique, committing/nonce-misuse, and related/weak-key models)
            _NON_MATH_TYPES = (
                "mode-attack", "mode-audit", "bound", "audit", "side-channel", "fault",
                "padding-oracle", "zero-sum", "biclique", "committing", "forgery",
                "nonce", "quantum", "grover", "simon", "related", "weak",
            )
            _NON_MATH_MODELS = (
                "unkeyed", "related", "weak", "fault", "side-channel", "nonce",
                "committing", "known-key", "chosen-key", "chosen-ciphertext", "physical",
            )
            total_r = int(cipher_info.get("rounds") or 0)
            key_bits = int(cipher_info.get("key_bits") or 128)
            block_bits = int(cipher_info.get("block_bits") or 128)
            math_std_attacks = [
                a for a in all_attacks
                if long_horizon._is_standard_model_attack(a)
                and not any(k in str(a.get("attack_type") or "").lower() for k in _NON_MATH_TYPES)
                and not any(k in str(a.get("model") or "").lower() for k in _NON_MATH_MODELS)
            ]
            math_best = math_std_attacks[0] if math_std_attacks else None
            math_best_r = int(math_best.get("rounds_broken") or math_best.get("distinguisher_rounds") or 0) if math_best else 0
            if total_r > 0 and math_best is not None:
                sr = int(math_best.get("rounds_broken") or 0)
                st = math_best.get("time_log2")
                birthday_cap = max(32.0, (float(block_bits) / 2.0) - 4.0)
                if (
                    sr >= total_r
                    and st is not None
                    and float(st) <= min(56.0, float(key_bits) - 24.0, birthday_cap)
                ):
                    is_full_broken_standard = True
            math_margin_pct: Optional[float] = None
            if total_r > 0:
                math_margin_pct = round(max(0.0, (total_r - math_best_r) / float(total_r)) * 100.0, 1)

    # Related local papers (hybrid semantic + SQL)
    local_papers: List[Dict[str, Any]] = []
    seen_p: set[str] = set()
    if frontier:
        for a in (frontier.get("attacks") or [])[:6]:
            ps = a.get("source_slug")
            if ps and ps not in seen_p:
                seen_p.add(ps)
                local_papers.append({
                    "slug": ps,
                    "title": a.get("source_title") or ps,
                    "year": a.get("source_year") or a.get("year"),
                    "venue": a.get("source_venue") or "",
                    "url": a.get("source_url") or "",
                    "match_reason": f"kb_attack:{a.get('attack_type')} ({a.get('rounds_broken') or a.get('distinguisher_rounds')}r)",
                })
    search_q = " ".join(x for x in (cipher_slug or "", method or "", goal[:80]) if x).strip()
    if search_q:
        try:
            sem = semantic_search.hybrid_search(conn, search_q, kind="paper", limit=6)
            for item in (sem.get("results") or []):
                slug = str(item.get("slug") or "")
                if not slug or slug in seen_p:
                    continue
                seen_p.add(slug)
                prow = query_one(conn, "SELECT slug, title, year, venue, url FROM papers WHERE slug=?", (slug,))
                if prow:
                    local_papers.append({
                        "slug": prow["slug"],
                        "title": prow["title"],
                        "year": prow["year"],
                        "venue": prow["venue"] or "",
                        "url": prow["url"] or "",
                        "match_reason": f"hybrid_semantic (score={round(float(item.get('rrf_score') or item.get('score') or 0.0), 3)})",
                    })
        except Exception:
            pass

    # Full-text PDF library hits
    pdf_hits: List[Dict[str, Any]] = []
    if cipher_slug or method:
        try:
            from . import library as lib_mod

            q_pdf = " ".join(x for x in (cipher_slug or "", method or "") if x).strip()
            pdf_res = lib_mod.search(conn, q_pdf, limit=3)
            for item in (pdf_res or [])[:3]:
                pdf_hits.append({
                    "paper": item.get("paper_slug") or item.get("title") or item.get("paper_id"),
                    "page": item.get("page_no") or item.get("page_num"),
                    "snippet": str(item.get("snippet") or item.get("text") or "")[:200],
                })
        except Exception:
            pass

    same_best_rounds = None
    if same_method_attacks:
        r_vals = [
            int(a.get("rounds_broken") or a.get("distinguisher_rounds") or 0)
            for a in same_method_attacks
            if (a.get("rounds_broken") or a.get("distinguisher_rounds"))
        ]
        if r_vals:
            same_best_rounds = max(r_vals)

    return {
        "cipher_found": cipher_info is not None,
        "cipher_info": {
            "slug": cipher_info["slug"],
            "name": cipher_info["name"],
            "family": cipher_info["family"],
            "block_bits": cipher_info["block_bits"],
            "key_bits": cipher_info["key_bits"],
            "total_rounds": cipher_info["rounds"],
        } if cipher_info else None,
        "is_deprecated": is_deprecated,
        "is_full_broken_standard": is_full_broken_standard,
        "standards_count": len(standards),
        "standards": [
            {"code": s.get("code"), "title": s.get("title"), "status": s.get("status"), "year": s.get("year")}
            for s in standards[:5]
        ],
        "overall_best_rounds": frontier["best_rounds_reached"] if frontier else None,
        "standard_best_rounds": frontier["standard_rounds_reached"] if frontier else None,
        "security_margin_pct": math_margin_pct if math_margin_pct is not None else (frontier["security_margin_pct"] if frontier else None),
        "raw_all_model_margin_pct": frontier["security_margin_pct"] if frontier else None,
        "total_kb_attacks_on_cipher": frontier["attack_count"] if frontier else 0,
        "best_attack": {
            "rounds_broken": (frontier["best_attack"] or {}).get("rounds_broken"),
            "distinguisher_rounds": (frontier["best_attack"] or {}).get("distinguisher_rounds"),
            "attack_type": (frontier["best_attack"] or {}).get("attack_type"),
            "model": (frontier["best_attack"] or {}).get("model"),
            "time_log2": (frontier["best_attack"] or {}).get("time_log2"),
            "data_log2": (frontier["best_attack"] or {}).get("data_log2"),
            "year": (frontier["best_attack"] or {}).get("year"),
            "source_slug": (frontier["best_attack"] or {}).get("source_slug"),
            "source_title": (frontier["best_attack"] or {}).get("source_title"),
            "source_url": (frontier["best_attack"] or {}).get("source_url"),
        } if frontier and frontier.get("best_attack") else None,
        "same_method_count": len(same_method_attacks),
        "same_method_best_rounds": same_best_rounds,
        "same_method_attacks": [
            {
                "rounds": a.get("rounds_broken") or a.get("distinguisher_rounds"),
                "attack_type": a.get("attack_type"),
                "model": a.get("model"),
                "time_log2": a.get("time_log2"),
                "data_log2": a.get("data_log2"),
                "year": a.get("year"),
                "source_slug": a.get("source_slug"),
                "source_title": a.get("source_title"),
                "source_url": a.get("source_url"),
            }
            for a in same_method_attacks[:6]
        ],
        "covered_methods": sorted(covered_methods),
        "local_papers": local_papers[:8],
        "fulltext_pdf_hits": pdf_hits,
    }


def _inspect_internal_memory(
    conn: sqlite3.Connection,
    cipher_slug: Optional[str],
    method: Optional[str],
) -> Dict[str, Any]:
    past_experiments: List[Dict[str, Any]] = []
    if cipher_slug:
        sql = "SELECT slug, cipher_slug, method, target_rounds, status, created_at FROM experiments WHERE cipher_slug=?"
        params: List[Any] = [cipher_slug]
        if method:
            sql += " AND (method=? OR method LIKE ?)"
            params.extend([method, f"%{method}%"])
        sql += " ORDER BY id DESC LIMIT 6"
        try:
            past_experiments = [dict(r) for r in query(conn, sql, params)]
        except Exception:
            past_experiments = []

    mem_hits: List[Dict[str, Any]] = []
    try:
        mrows = memory.list_memory(conn, cipher=cipher_slug, limit=12) if cipher_slug else memory.list_memory(conn, limit=12)
        for m in mrows:
            text = f"{m.get('title') or ''} {m.get('summary') or ''} {m.get('method') or ''}".lower()
            if (not cipher_slug or cipher_slug in text or m.get("cipher_slug") == cipher_slug) and (
                not method or method in text
            ):
                mem_hits.append({
                    "kind": m.get("kind"),
                    "title": m.get("title"),
                    "summary": str(m.get("summary") or "")[:200],
                    "cipher": m.get("cipher_slug"),
                    "method": m.get("method"),
                })
    except Exception:
        pass

    graveyard_hits: List[str] = []
    try:
        content = str(living_memory.read_file("GRAVEYARD") or "")
        for line in content.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(">"):
                continue
            low = s.lower()
            if cipher_slug and cipher_slug in low:
                if (not method) or (method in low) or (method.replace("-", " ") in low):
                    graveyard_hits.append(s[:220])
    except Exception:
        pass

    return {
        "past_experiments_count": len(past_experiments),
        "past_experiments": past_experiments,
        "memory_lessons_count": len(mem_hits),
        "memory_lessons": mem_hits[:5],
        "graveyard_dead_ends_count": len(graveyard_hits),
        "graveyard_dead_ends": graveyard_hits[:5],
    }


def _inspect_platform_tooling(
    conn: sqlite3.Connection,
    cipher_slug: Optional[str],
    method: Optional[str],
) -> Dict[str, Any]:
    if not cipher_slug:
        return {
            "readiness": "open_exploration",
            "engines": [],
            "supports_spn_cpsat": False,
            "supports_cipher_dag": False,
            "supports_key_recovery_stitcher": False,
            "templates_count": 0,
        }

    from .analysis import cipher_ir, key_recovery_stitcher, spn_ciphers

    cap_rows = [r for r in capabilities.matrix() if r.get("cipher") == cipher_slug]
    impl_methods = sorted({str(r.get("method")) for r in cap_rows if str(r.get("status", "")).startswith("implemented")})
    exact_method_impl = bool(
        method and any(_attack_type_matches(str(r.get("method") or ""), method) for r in cap_rows if str(r.get("status", "")).startswith("implemented"))
    )
    has_spn = cipher_slug in spn_ciphers.ALL_SPN_SPECS
    has_dag = any(cipher_slug in k for k in cipher_ir.list_preset_dags())
    has_kr = cipher_slug in key_recovery_stitcher.ALL_STITCH_CIPHERS

    tpl_cnt = 0
    try:
        trow = query_one(
            conn,
            "SELECT COUNT(*) AS n FROM code_templates WHERE LOWER(name) LIKE ? OR LOWER(COALESCE(description,'')) LIKE ? OR LOWER(COALESCE(tags,'')) LIKE ?",
            (f"%{cipher_slug}%", f"%{cipher_slug}%", f"%{cipher_slug}%"),
        )
        tpl_cnt = int(trow["n"]) if trow else 0
    except Exception:
        tpl_cnt = 0

    if exact_method_impl or (has_spn and method in ("differential", "linear", "impossible-differential", "zero-correlation", "boomerang", "integral", "key-recovery")) or has_kr:
        readiness = "direct_executable"
    elif impl_methods or has_dag or tpl_cnt > 0:
        readiness = "partial_tooling"
    else:
        readiness = "needs_custom_model"

    return {
        "readiness": readiness,
        "implemented_methods": impl_methods[:12],
        "exact_method_implemented": exact_method_impl,
        "supports_spn_cpsat": has_spn,
        "supports_cipher_dag": has_dag,
        "supports_key_recovery_stitcher": has_kr,
        "templates_count": tpl_cnt,
    }


# ---------------------------------------------------------------------------
# Scoring, Verdict & Concrete Pivot Synthesis
# ---------------------------------------------------------------------------

def _build_pivot_suggestions(
    local: Dict[str, Any],
    target: Dict[str, Any],
    online: Dict[str, Any],
) -> List[Dict[str, Any]]:
    pivots: List[Dict[str, Any]] = []
    cinfo = local.get("cipher_info") or {}
    cslug = target.get("cipher_slug")
    cname = cinfo.get("name") or (cslug.upper() if cslug else "目标算法")
    family = str(cinfo.get("family") or "block").lower()
    total_r = int(cinfo.get("total_rounds") or 0)
    covered = set(local.get("covered_methods") or [])
    cur_method = target.get("method")

    # 1. Suggest unexplored methods on the same cipher (if not deprecated/broken)
    if cslug and not local.get("is_deprecated") and not local.get("is_full_broken_standard"):
        candidates = FAMILY_EXPLORATION_METHODS.get(family, FAMILY_EXPLORATION_METHODS["block"])
        unexplored = [m for m in candidates if m not in covered and m != cur_method]
        if unexplored:
            top_m = unexplored[:3]
            pivots.append({
                "kind": "unexplored_method_gap",
                "title": f"转向 {cname} 尚未被文献充分覆盖的攻击范式：{', '.join(top_m)}",
                "rationale": f"本地核验知识库中对 `{cslug}` 尚未收录 {', '.join(top_m)} 方向的已验证攻击记录，存在更高原创空间。",
                "suggested_prompt": f"对 {cname} 开展 {top_m[0]} 密码分析，先评估前人工作与可行性，再构建缩减轮验证模型",
            })

        # 2. Suggest concrete round threshold above current frontier
        ref_rounds = max(
            [r for r in (local.get("same_method_best_rounds"), online.get("max_claimed_rounds")) if r is not None],
            default=None,
        )
        if ref_rounds is not None and total_r > 0 and ref_rounds < total_r:
            next_r = min(total_r, ref_rounds + 1)
            pivots.append({
                "kind": "raise_round_target",
                "title": f"将目标轮数提升至 ≥ {next_r}/{total_r} 轮（或改为复杂度/数据量优化）",
                "rationale": f"当前同方法公开前沿已达 {ref_rounds}/{total_r} 轮；若仍停留在 ≤{ref_rounds} 轮仅能算复现，建议冲击 {next_r} 轮区分器或采用 Joint CP-SAT 降低外围密钥恢复复杂度。",
                "suggested_prompt": f"使用 Joint CP-SAT 评估 {cname} 在 {next_r} 轮附近（或外围子密钥降维）的 {cur_method or 'differential'} 密钥恢复可行性",
            })

    # 3. Suggest 2024–2026 frontier peers (especially when current cipher is broken/deprecated/crowded)
    peers = [p for p in FRONTIER_PEER_CIPHERS.get(family, FRONTIER_PEER_CIPHERS["block"]) if p != cslug][:3]
    if peers:
        pivots.append({
            "kind": "frontier_peer_cipher",
            "title": f"切换至同家族 2024–2026 高前沿原语：{', '.join(p.upper() for p in peers)}",
            "rationale": "这些算法属于近年 NIST/IRTF 标准化或零知识/6G 前沿原语，研究热度高且仍有较大安全边际与分析空白。",
            "suggested_prompt": f"评估对 {peers[0].upper()} 开展 {cur_method or 'differential'} 分析的前人工作与研究价值",
        })

    return pivots[:4]


def assess_research_value(
    conn: sqlite3.Connection,
    goal: str,
    *,
    cipher: Optional[str] = None,
    method: Optional[str] = None,
    target_rounds: Optional[int] = None,
    attack_model: Optional[str] = None,
    online: bool = True,
    since: str = "2018-01-01",
    limit_per_source: int = 5,
    timeout_seconds: float = 10.0,
    sources: Optional[Sequence[Tuple[str, Callable[..., List[Dict[str, Any]]]]]] = None,
    auto_ingest_drafts: bool = False,
    inbox_path: Optional[Path] = None,
    record: bool = True,
) -> Dict[str, Any]:
    """Run the full 4-layer autonomous prior-art search & research-value gate."""
    t0 = time.perf_counter()
    ensure_table(conn)
    target = parse_research_target(
        conn,
        goal,
        cipher=cipher,
        method=method,
        target_rounds=target_rounds,
        attack_model=attack_model,
    )
    cslug = target["cipher_slug"]
    meth = target["method"]
    t_rounds = target["target_rounds"]

    local = _inspect_local_kb(conn, target["goal"], cslug, meth)
    mem_state = _inspect_internal_memory(conn, cslug, meth)
    tooling = _inspect_platform_tooling(conn, cslug, meth)

    if online:
        online_res = search_online_literature(
            conn,
            target["goal"],
            cipher_name=(local.get("cipher_info") or {}).get("name"),
            cipher_slug=cslug,
            method=meth,
            since=since,
            limit_per_source=limit_per_source,
            timeout_seconds=timeout_seconds,
            sources=sources,
            auto_ingest_drafts=auto_ingest_drafts,
            inbox_path=inbox_path,
        )
    else:
        online_res = {
            "queries": [],
            "since": since,
            "online_status": "offline_kb_only",
            "sources_total": 0,
            "sources_ok": 0,
            "sources": {},
            "hit_count": 0,
            "hits": [],
            "new_not_in_kb_count": 0,
            "new_not_in_kb": [],
            "max_claimed_rounds": None,
            "draft_ingest": None,
            "errors": [],
            "elapsed_seconds": 0.0,
        }

    # ------------------------------------------------------------------
    # Transparent 5-Axis Scoring (0..100 each)
    # ------------------------------------------------------------------
    reasons: List[str] = []
    warnings_list: List[str] = []

    # Axis 1: Originality Headroom (30%)
    orig_score = 82.0
    same_best = local.get("same_method_best_rounds")
    std_best = local.get("standard_best_rounds")
    online_max = online_res.get("max_claimed_rounds")
    known_ceiling = max([r for r in (same_best, online_max) if r is not None], default=None)

    if t_rounds is not None and known_ceiling is not None:
        if t_rounds <= known_ceiling:
            gap = known_ceiling - t_rounds
            orig_score = max(10.0, 32.0 - min(22.0, gap * 3.0))
            reasons.append(
                f"目标 {t_rounds} 轮未超过已知同方法前沿（本地 KB={same_best or '-'} 轮，在线文献最高={online_max or '-'} 轮），直接做同模型攻击重复风险极高。"
            )
        elif t_rounds == known_ceiling + 1:
            orig_score = 86.0
            reasons.append(f"目标 {t_rounds} 轮恰好高出当前已知前沿（{known_ceiling} 轮）1 轮，属于典型可冲击前沿区间。")
        else:
            orig_score = 92.0
            reasons.append(f"目标 {t_rounds} 轮高于已知同方法前沿（{known_ceiling} 轮），具有明确轮数突破空间（需核验数据/时间边界）。")
    elif t_rounds is not None and std_best is not None and t_rounds <= max(1, std_best - 3) and not meth:
        orig_score = 35.0
        reasons.append(f"目标 {t_rounds} 轮显著低于该算法标准单密钥前沿（{std_best} 轮），更适合作为教学/基线实验。")
    else:
        if local["same_method_count"] >= 3:
            orig_score -= 22.0
            reasons.append(f"本地 KB 已有 {local['same_method_count']} 条同类攻击记录（最高 {same_best} 轮），该细分方向竞争密集。")
        elif local["same_method_count"] == 0 and cslug and meth:
            orig_score = 90.0
            reasons.append(f"本地核验 KB 中对 `{cslug}` 的 `{meth}` 方向暂无已有攻击记录，存在潜在方法空白。")

    if online_res["hit_count"] >= 6:
        orig_score = max(12.0, orig_score - 18.0)
        warnings_list.append(f"在线文献源命中 {online_res['hit_count']} 篇高相关论文（其中 {online_res['new_not_in_kb_count']} 篇尚未收录进本地 KB），立项前请逐篇核对具体轮数与复杂度。")
    elif online_res["hit_count"] >= 2:
        orig_score = max(15.0, orig_score - 8.0)
        if online_res["new_not_in_kb_count"] > 0:
            warnings_list.append(f"在线检索发现 {online_res['new_not_in_kb_count']} 篇本地 KB 尚未收录的相关论文，建议先查阅全文或暂存草稿。")

    # Axis 2: Scientific Significance & Security Margin (25%)
    sig_score = 72.0
    margin = local.get("security_margin_pct")
    if local["is_deprecated"] or local["is_full_broken_standard"]:
        sig_score = 18.0
        reasons.append(
            f"`{cslug}` 属于已正式弃用或标准模型下已全轮实际攻破的算法（安全边际 {margin if margin is not None else 0}%），新攻击立项价值很低，仅建议用于历史对比/防御迁移。"
        )
    elif margin is not None:
        if margin >= 35.0:
            sig_score = 88.0
            reasons.append(f"`{cslug}` 当前剩余安全边际约 {margin}%，仍有显著可研究分析空间。")
        elif margin >= 15.0:
            sig_score = 74.0
            reasons.append(f"`{cslug}` 当前剩余安全边际约 {margin}%，属活跃密码分析攻防前沿。")
        elif margin > 0.0:
            sig_score = 52.0
            reasons.append(f"`{cslug}` 剩余安全边际仅 {margin}%，已接近全轮前沿，进一步推进难度较大。")
        else:
            sig_score = 30.0
            reasons.append(f"`{cslug}` 在全模型下已触及全轮（安全边际 0%），除非切换至标准单密钥/更低复杂度模型，否则新增攻防意义有限。")
    if local["standards_count"] > 0 and not local["is_deprecated"]:
        sig_score = min(100.0, sig_score + 8.0)

    # Axis 3: Method Gap Score (20%)
    if cslug and meth:
        if local["same_method_count"] == 0:
            gap_score = 92.0
        elif local["same_method_count"] == 1:
            gap_score = 68.0
        elif local["same_method_count"] == 2:
            gap_score = 52.0
        else:
            gap_score = 32.0
    elif cslug:
        gap_score = 65.0
    else:
        gap_score = 55.0

    # Axis 4: Platform Tooling & Feasibility (15%)
    readiness = tooling["readiness"]
    if readiness == "direct_executable":
        feas_score = 92.0
        reasons.append("平台已内置对应求解器/分析引擎（可直接端到端运行并独立复核）。")
    elif readiness == "partial_tooling":
        feas_score = 68.0
        reasons.append("平台具备部分参考实现/模板或 CipherDAG 支持，可快速构建最小可验证实验。")
    elif readiness == "open_exploration":
        feas_score = 60.0
    else:
        feas_score = 42.0
        warnings_list.append("该算法/方法暂无现成一键求解器，需先在工作区构建自定义 SAT/MILP/CP-SAT 或统计原型模型。")

    # Axis 5: Internal Memory / Graveyard Dedup Health (10%)
    dedup_score = 95.0
    if mem_state["graveyard_dead_ends_count"] > 0:
        dedup_score -= 45.0
        warnings_list.append(
            f"活记忆 GRAVEYARD 中存在 {mem_state['graveyard_dead_ends_count']} 条与该方向相关的已证伪死路，推进前必须先更换假设或模型！"
        )
    if mem_state["past_experiments_count"] > 0:
        dedup_score -= min(30.0, mem_state["past_experiments_count"] * 12.0)
        warnings_list.append(
            f"平台实验库中已有 {mem_state['past_experiments_count']} 条该算法/方法的历史实验记录，避免重复跑完全相同参数。"
        )
    dedup_score = max(10.0, dedup_score)

    overall = round(
        0.30 * orig_score
        + 0.25 * sig_score
        + 0.20 * gap_score
        + 0.15 * feas_score
        + 0.10 * dedup_score,
        1,
    )

    # ------------------------------------------------------------------
    # Verdict Decision Gate
    # ------------------------------------------------------------------
    if (local["is_deprecated"] or local["is_full_broken_standard"]) and not target["explicit_baseline"]:
        verdict = "STOP_ALREADY_BROKEN"
    elif t_rounds is not None and known_ceiling is not None and t_rounds <= known_ceiling:
        verdict = "BASELINE_ONLY" if target["explicit_baseline"] or (known_ceiling - t_rounds >= 2) else "PIVOT_RECOMMENDED"
    elif target["explicit_baseline"]:
        verdict = "BASELINE_ONLY"
    elif mem_state["graveyard_dead_ends_count"] > 0 and orig_score < 65:
        verdict = "PIVOT_RECOMMENDED"
    elif orig_score < 45.0 or overall < 48.0:
        verdict = "PIVOT_RECOMMENDED"
    elif overall >= 72.0 and orig_score >= 65.0 and sig_score >= 60.0:
        verdict = "GO_HIGH_VALUE"
    else:
        verdict = "GO_INCREMENTAL"

    if online_res["online_status"] == "offline_kb_only":
        warnings_list.append("当前为离线/仅本地 KB 模式（未连上外部在线数据库），结论基于本地 1,050 篇文献与 691 条核验攻击；正式立项前建议联网复核最新 ePrint/arXiv。")
    elif online_res["online_status"] == "partial":
        warnings_list.append(f"本次在线检索仅 {online_res['sources_ok']}/{online_res['sources_total']} 个外部数据库响应成功，存在漏检风险。")

    pivots = _build_pivot_suggestions(local, target, online_res)
    vmeta = VERDICT_META[verdict]

    report: Dict[str, Any] = {
        "ok": True,
        "generated_at": utcnow(),
        "target": target,
        "verdict": verdict,
        "verdict_label_zh": vmeta["label_zh"],
        "verdict_tone": vmeta["tone"],
        "recommended_action": vmeta["action"],
        "overall_score": overall,
        "scores": {
            "originality_headroom": round(orig_score, 1),
            "scientific_significance": round(sig_score, 1),
            "method_gap": round(gap_score, 1),
            "platform_feasibility": round(feas_score, 1),
            "memory_dedup_health": round(dedup_score, 1),
        },
        "summary_reasons": reasons,
        "warnings": warnings_list,
        "local_kb": local,
        "online_literature": online_res,
        "internal_memory": mem_state,
        "platform_tooling": tooling,
        "pivot_suggestions": pivots,
        "claim_boundary": (
            "本评估综合本地 356 算法/691 核验攻击/1,050 文献与在线学术数据库（ePrint/OpenAlex/Crossref/arXiv/DBLP）给出立项查重与价值建议，"
            "用于避免重复劳动与指导选题，不构成形式化“首次/新颖性”证明。"
        ),
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }

    if record:
        cur = conn.execute(
            "INSERT INTO research_prior_art_checks "
            "(goal, cipher_slug, method, target_rounds, attack_model, verdict, overall_score, "
            "online_status, local_best_rounds, online_max_rounds, online_hits_count, new_papers_count, report_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                target["goal"],
                cslug,
                meth,
                t_rounds,
                target["attack_model"],
                verdict,
                float(overall),
                online_res["online_status"],
                local.get("same_method_best_rounds") or local.get("overall_best_rounds"),
                online_res.get("max_claimed_rounds"),
                int(online_res.get("hit_count") or 0),
                int(online_res.get("new_not_in_kb_count") or 0),
                jdump(report),
                report["generated_at"],
            ),
        )
        conn.commit()
        report["check_id"] = int(cur.lastrowid)

    return report


def render_markdown(report: Dict[str, Any]) -> str:
    """Render a concise, publication-grade Chinese Markdown report for CLI/Copilot/Team Blackboard."""
    tgt = report.get("target") or {}
    sc = report.get("scores") or {}
    loc = report.get("local_kb") or {}
    onl = report.get("online_literature") or {}
    mem = report.get("internal_memory") or {}
    tool = report.get("platform_tooling") or {}

    lines = [
        f"## 🧭 自主文献查重与研究价值评估：`{report.get('verdict')}`（综合评分 **{report.get('overall_score')}/100**）",
        "",
        f"- **评估结论**：**{report.get('verdict_label_zh')}**（建议动作：`{report.get('recommended_action')}`）",
        f"- **解析目标**：算法=`{tgt.get('cipher_slug') or '未指定'}` · 方法=`{tgt.get('method') or '未指定'}` · 目标轮数=`{tgt.get('target_rounds') or '未指定'}` · 模型=`{tgt.get('attack_model')}`",
        f"- **在线查重状态**：`{onl.get('online_status')}`（外部数据库成功 `{onl.get('sources_ok')}/{onl.get('sources_total')}`，命中 `{onl.get('hit_count')}` 篇，其中 `{onl.get('new_not_in_kb_count')}` 篇为本地 KB 未收录新文献）",
        "",
        "| 评估维度 | 得分 (0–100) | 说明 |",
        "| --- | ---: | --- |",
        f"| 原创/未重叠空间 (30%) | **{sc.get('originality_headroom')}** | 本地同方法最高 `{loc.get('same_method_best_rounds') or '-'}` 轮；在线文献最高 `{onl.get('max_claimed_rounds') or '-'}` 轮 |",
        f"| 科研意义与安全边际 (25%) | **{sc.get('scientific_significance')}** | 安全边际 `{loc.get('security_margin_pct') if loc.get('security_margin_pct') is not None else '-'}%`；弃用=`{loc.get('is_deprecated')}` |",
        f"| 方法空白度 (20%) | **{sc.get('method_gap')}** | 本地同方法记录 `{loc.get('same_method_count', 0)}` 条 |",
        f"| 平台可执行性 (15%) | **{sc.get('platform_feasibility')}** | 工具就绪度：`{tool.get('readiness')}` |",
        f"| 内部防重复健康度 (10%) | **{sc.get('memory_dedup_health')}** | 历史实验 `{mem.get('past_experiments_count', 0)}` 条；GRAVEYARD 死路 `{mem.get('graveyard_dead_ends_count', 0)}` 条 |",
        "",
    ]

    if report.get("summary_reasons"):
        lines.append("### 核心研判依据")
        for r in report["summary_reasons"]:
            lines.append(f"- {r}")
        lines.append("")

    if report.get("warnings"):
        lines.append("### 风险与边界提醒")
        for w in report["warnings"]:
            lines.append(f"- ⚠️ {w}")
        lines.append("")

    best_atk = loc.get("best_attack")
    if best_atk:
        lines.append("### 本地核验知识库已知前沿")
        lines.append(
            f"- 最高触及：**{best_atk.get('rounds_broken') or best_atk.get('distinguisher_rounds')} 轮** "
            f"（`{best_atk.get('model')}` · `{best_atk.get('attack_type')}`，"
            f"T=`2^{best_atk.get('time_log2')}` / D=`2^{best_atk.get('data_log2')}`，"
            f"出处：`{best_atk.get('source_slug')}` · {best_atk.get('source_title')}，{best_atk.get('year')}）"
        )
        lines.append("")

    if onl.get("hits"):
        lines.append("### 在线学术文献检索命中（ePrint / OpenAlex / Crossref / arXiv / DBLP）")
        for h in onl["hits"][:6]:
            tag = "🆕 KB未收录" if not h.get("in_local_kb") else "已在KB"
            rtxt = f" · 提及轮数={h['claimed_rounds']}" if h.get("claimed_rounds") else ""
            lines.append(
                f"- [{tag}] ({h.get('year') or '-'} · `{h.get('source')}`) **{h.get('title')}**{rtxt} {h.get('url') or ''}"
            )
        lines.append("")

    if report.get("pivot_suggestions"):
        lines.append("### 推荐研究方向 / 调整建议（Pivot）")
        for idx, p in enumerate(report["pivot_suggestions"], 1):
            lines.append(f"{idx}. **{p['title']}** — {p['rationale']}")
        lines.append("")

    lines.append(f"> {report.get('claim_boundary')}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# AI Research Topic Recommender ("What is most worth researching today?")
# ---------------------------------------------------------------------------

_CURATED_FRONTIER_POOL: List[Tuple[str, str, str]] = [
    ("ascon-aead128", "differential-linear", "NIST SP 800-232 (2025) 正式标准，剩余数学安全边际高，适合差分-线性与密钥承诺联动研究"),
    ("hctr2", "committing", "NIST Accordion 宽分组磁盘加密前沿，多密钥承诺与模式级篡改隔离尚存研究空白"),
    ("aegis-128x2", "differential-linear", "IRTF RFC 10032 双通道 SIMD 高速 AEAD，线性/差分-线性状态传播尚少系统分析"),
    ("neptune", "algebraic", "现代 ZK 素域置换原语，低维 CICO / Gröbner 代数次数增长边界值得系统刻画"),
    ("rocca", "integral", "6G 超高速 AES-NI AEAD 原语，缩减轮可分性与多状态扩散下界具备明确分析空间"),
    ("schwaemm", "boomerang", "NIST LWC 决赛 Arx-Sponge AEAD，回旋镖与差分-线性区分器尚未充分覆盖"),
    ("poseidon2", "algebraic", "主流零知识证明哈希，素域插值与 FreeLunch/Gröbner 复杂度边界持续活跃"),
    ("qarmav2", "impossible-differential", "低延迟可调分组密码新版，相关调柄不可能差分与零相关边界具备研究价值"),
    ("deoxys-bc", "boomerang", "TWEAKEY 框架旗舰算法，相关调柄回旋镖/矩形攻击与密钥恢复缝合仍有优化空间"),
    ("warp", "zero-correlation", "32 分支轻量级 GFN 分组密码，零相关线性与多轮密钥恢复复杂度可进一步探索"),
    ("skinny", "key-recovery", "轻量级 TWEAKEY 标杆，ToSC 级联合目标 CP-SAT 外围子密钥优化具备直接可复现成果"),
    ("ciminion", "algebraic", "MPC/ZK 友好低乘深度原语，高次代数插值与零和区分器具有明确方法空白"),
]


def recommend_research_topics(
    conn: sqlite3.Connection,
    *,
    family: Optional[str] = None,
    limit: int = 8,
) -> Dict[str, Any]:
    """Autonomously mine the 356-cipher / 691-attack KB to recommend the highest-value,
    unexplored, platform-executable research topics today (filtering out deprecated/broken ciphers)."""
    t0 = time.perf_counter()
    fam_filter = (family or "").strip().lower() or None
    candidates: List[Dict[str, Any]] = []
    seen_slugs: set[str] = set()

    # 1. Score curated 2024–2026 frontier pool against LIVE local KB (zero hardcoding of scores!)
    for cslug, meth, blurb in _CURATED_FRONTIER_POOL:
        row = query_one(conn, "SELECT slug, name, family, block_bits, key_bits, rounds FROM ciphers WHERE slug=?", (cslug,))
        if not row:
            continue
        if fam_filter and str(row["family"] or "").lower() != fam_filter:
            continue
        loc = _inspect_local_kb(conn, f"{cslug} {meth}", cslug, meth)
        if loc["is_deprecated"] or loc["is_full_broken_standard"]:
            continue
        tool = _inspect_platform_tooling(conn, cslug, meth)
        margin = float(loc.get("security_margin_pct") if loc.get("security_margin_pct") is not None else 50.0)
        method_gap = 92.0 if loc["same_method_count"] == 0 else (68.0 if loc["same_method_count"] == 1 else 48.0)
        feas = 92.0 if tool["readiness"] == "direct_executable" else (72.0 if tool["readiness"] == "partial_tooling" else 52.0)
        opp_score = round(min(99.0, 0.40 * method_gap + 0.35 * min(100.0, margin + 25.0) + 0.25 * feas), 1)
        seen_slugs.add(cslug)
        cname = str(row["name"] or cslug.upper())
        candidates.append({
            "cipher_slug": cslug,
            "cipher_name": cname,
            "family": str(row["family"] or "block"),
            "recommended_method": meth,
            "opportunity_score": opp_score,
            "security_margin_pct": loc.get("security_margin_pct"),
            "same_method_kb_records": loc["same_method_count"],
            "tooling_readiness": tool["readiness"],
            "rationale": blurb,
            "suggested_topic": f"研究 {cname} ({cslug}) 的 {meth} 密码分析与安全边界评估",
        })

    # 2. Also dynamically discover additional high-margin ciphers from the DB if we need more
    if len(candidates) < max(limit, 8):
        extra_sql = "SELECT slug, name, family, rounds FROM ciphers WHERE rounds IS NOT NULL AND rounds >= 8"
        extra_params: List[Any] = []
        if fam_filter:
            extra_sql += " AND LOWER(family)=?"
            extra_params.append(fam_filter)
        extra_sql += " ORDER BY slug LIMIT 40"
        for row in query(conn, extra_sql, extra_params):
            cslug = str(row["slug"])
            if cslug in seen_slugs or cslug in DEPRECATED_OR_BROKEN_SLUGS:
                continue
            fam = str(row["family"] or "block").lower()
            methods_pool = FAMILY_EXPLORATION_METHODS.get(fam, FAMILY_EXPLORATION_METHODS["block"])
            loc = _inspect_local_kb(conn, cslug, cslug, None)
            if loc["is_deprecated"] or loc["is_full_broken_standard"]:
                continue
            covered = set(loc.get("covered_methods") or [])
            unexplored = [m for m in methods_pool if m not in covered]
            if not unexplored:
                continue
            meth = unexplored[0]
            margin = float(loc.get("security_margin_pct") if loc.get("security_margin_pct") is not None else 45.0)
            if margin < 25.0:
                continue
            tool = _inspect_platform_tooling(conn, cslug, meth)
            feas = 90.0 if tool["readiness"] == "direct_executable" else (70.0 if tool["readiness"] == "partial_tooling" else 50.0)
            opp_score = round(min(96.0, 0.40 * 90.0 + 0.35 * min(100.0, margin + 20.0) + 0.25 * feas), 1)
            seen_slugs.add(cslug)
            cname = str(row["name"] or cslug.upper())
            candidates.append({
                "cipher_slug": cslug,
                "cipher_name": cname,
                "family": fam,
                "recommended_method": meth,
                "opportunity_score": opp_score,
                "security_margin_pct": loc.get("security_margin_pct"),
                "same_method_kb_records": 0,
                "tooling_readiness": tool["readiness"],
                "rationale": f"本地 KB 中对 `{cslug}` 的 `{meth}` 方向暂无已核验攻击记录，当前数学安全边际 {margin}%。",
                "suggested_topic": f"研究 {cname} ({cslug}) 的 {meth} 密码分析与安全边界评估",
            })

    candidates.sort(key=lambda x: (x["opportunity_score"], x["same_method_kb_records"] == 0), reverse=True)
    return {
        "ok": True,
        "family": fam_filter or "all",
        "count": min(len(candidates), max(1, int(limit))),
        "recommendations": candidates[: max(1, int(limit))],
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }


# ---------------------------------------------------------------------------
# 1-Click Literature Draft Inbox Triage (kb/literature/inbox.yaml -> user.yaml)
# ---------------------------------------------------------------------------

def list_inbox_drafts(*, inbox_path: Optional[Path] = None, limit: int = 50) -> List[Dict[str, Any]]:
    """Return unverified online literature drafts waiting in kb/literature/inbox.yaml."""
    target = inbox_path or literature.INBOX_PATH
    papers = literature._load_papers(target)
    out = []
    for p in papers[: max(1, int(limit))]:
        out.append({
            "slug": p.get("slug"),
            "title": p.get("title"),
            "authors": p.get("authors") or "",
            "year": p.get("year"),
            "venue": p.get("venue") or "",
            "url": p.get("url") or "",
            "abstract": str(p.get("abstract") or "")[:300],
            "tags": p.get("tags") or [],
            "status": p.get("status") or "draft",
            "notes": p.get("notes") or "",
        })
    return out


def approve_inbox_draft(
    conn: Optional[sqlite3.Connection],
    slug: str,
    *,
    inbox_path: Optional[Path] = None,
    user_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Promote one draft paper from inbox.yaml into user.yaml and refresh SQLite."""
    src_path = inbox_path or literature.INBOX_PATH
    dst_path = user_path or literature.USER_PATH
    inbox = literature._load_papers(src_path)
    chosen: Optional[Dict[str, Any]] = None
    remaining: List[Dict[str, Any]] = []
    for p in inbox:
        if str(p.get("slug") or "") == str(slug) and chosen is None:
            chosen = dict(p)
        else:
            remaining.append(p)
    if chosen is None:
        return {"ok": False, "error": f"draft not found: {slug}"}

    chosen["status"] = "user"
    tags = [t for t in (chosen.get("tags") or []) if t != "inbox"]
    if "promoted-from-inbox" not in tags:
        tags.append("promoted-from-inbox")
    chosen["tags"] = tags
    chosen["notes"] = (str(chosen.get("notes") or "").strip() + " [经由 SymAgent 一键审核转正入库]").strip()

    user_papers = literature._load_papers(dst_path)
    if not any(str(x.get("slug") or "") == str(slug) for x in user_papers):
        user_papers.append(chosen)
    literature._write_papers(dst_path, user_papers)
    literature._write_papers(src_path, remaining)

    ingested = False
    if conn is not None:
        try:
            conn.execute(
                "INSERT OR REPLACE INTO papers (slug, title, authors, year, venue, category, subcategory, abstract, url, tags, status, notes) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(chosen.get("slug")),
                    str(chosen.get("title") or ""),
                    str(chosen.get("authors") or ""),
                    chosen.get("year"),
                    str(chosen.get("venue") or ""),
                    str(chosen.get("category") or "user"),
                    str(chosen.get("subcategory") or "curated"),
                    str(chosen.get("abstract") or ""),
                    str(chosen.get("url") or ""),
                    ",".join(str(t) for t in (chosen.get("tags") or [])),
                    "user",
                    str(chosen.get("notes") or ""),
                ),
            )
            conn.commit()
            ingested = True
        except Exception:
            ingested = False

    return {
        "ok": True,
        "action": "approved",
        "slug": slug,
        "title": chosen.get("title"),
        "ingested_to_db": ingested,
        "remaining_drafts": len(remaining),
    }


def dismiss_inbox_draft(slug: str, *, inbox_path: Optional[Path] = None) -> Dict[str, Any]:
    """Remove an unwanted draft paper from inbox.yaml."""
    src_path = inbox_path or literature.INBOX_PATH
    inbox = literature._load_papers(src_path)
    remaining = [p for p in inbox if str(p.get("slug") or "") != str(slug)]
    if len(remaining) == len(inbox):
        return {"ok": False, "error": f"draft not found: {slug}"}
    literature._write_papers(src_path, remaining)
    return {"ok": True, "action": "dismissed", "slug": slug, "remaining_drafts": len(remaining)}
