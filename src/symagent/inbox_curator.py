"""Smart Automated Literature Draft Inbox Triage & Batch Curator (Wave-26).

Scores every draft paper waiting in `kb/literature/inbox.yaml` for symmetric
cryptanalysis relevance (0-100), checks canonical URL / normalized-title
duplication against the local 1,050+ paper SQLite KB, infers canonical
`(category, subcategory)` taxonomy via `kb_sync.classify_paper_taxonomy`,
and supports 1-click batch dismissal of noise/duplicates or batch approval
of high-relevance drafts into `kb/literature/user.yaml` + SQLite.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import kb_sync, literature, prior_art
from .db import query

_SYM_KEYWORDS = (
    "differential", "linear cryptanalysis", "boomerang", "rectangle", "impossible differential",
    "zero-correlation", "integral", "division property", "cube attack", "superpoly",
    "meet-in-the-middle", "mitm", "rebound", "super-sbox", "preimage", "collision",
    "block cipher", "stream cipher", "aead", "authenticated encryption", "sponge",
    "s-box", "sbox", "feistel", "arx", "spn", "tweakey", "tweakable", "key recovery",
    "distinguisher", "neural distinguisher", "milp", "sat", "cp-sat", "groebner", "gröbner",
    "cico", "algebraic", "slide attack", "invariant subspace", "committing", "masking",
    "side-channel", "fault", "ascon", "aes", "sm4", "chacha", "salsa", "present", "gift",
    "skinny", "speck", "simon", "trivium", "grain", "keccak", "sha-2", "sha-3", "blake",
    "poseidon", "camellia", "aegis", "rocca", "hctr", "xts", "mac", "prf", "hash",
    "cryptanalysis", "master-key", "masterkey", "weak-key", "midori", "pseudorandom function",
    "quantum cryptanalysis", "quantum circuit", "cipher",
)

_OFFTOPIC_PENALTIES = (
    "watermarking", "reed-solomon", "reed--solomon", "sieve", "3 and 4-sieves",
    "lattice", "lwe", "mlwe", "kyber", "dilithium", "fhe bootstrapping", "zk-snark",
    "elliptic curve", "isogeny", "rsa", "signature scheme", "oblivious transfer",
    "mpc protocol", "blockchain", "consensus", "neural network pruning",
)


def _norm_title(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def _canon_url_ids(url: str) -> set[str]:
    u = (url or "").strip().lower()
    out: set[str] = set()
    for m in re.finditer(r"eprint\.iacr\.org/(\d{4})/(\d+)", u):
        out.add(f"eprint:{m.group(1)}/{int(m.group(2))}")
    for m in re.finditer(r"arxiv\.org/abs/(\d{4}\.\d+)", u):
        out.add(f"arxiv:{m.group(1)}")
    for m in re.finditer(r"doi\.org/(10\.\d{4,9}/[^\s\"'<>#]+)", u):
        out.add("doi:" + m.group(1).rstrip(".,;)/"))
    return out


def triage_inbox_drafts(
    conn: sqlite3.Connection,
    *,
    inbox_path: Optional[Path] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Analyze every draft in `inbox.yaml` and assign relevance score, taxonomy, and verdict."""
    drafts = prior_art.list_inbox_drafts(inbox_path=inbox_path, limit=limit)

    # Index existing curated (non-draft) KB papers for duplicate detection,
    # avoiding self-matching inbox drafts that kb.ingest_literature already synced with status='draft'.
    existing_slugs: set[str] = set()
    existing_titles: Dict[str, str] = {}
    existing_ids: Dict[str, str] = {}
    for r in query(conn, "SELECT slug, title, url FROM papers WHERE COALESCE(status, 'seed') != 'draft'"):
        sl = str(r["slug"] or "")
        existing_slugs.add(sl)
        nt = _norm_title(str(r["title"] or ""))
        if nt:
            existing_titles[nt] = sl
        for cid in _canon_url_ids(str(r["url"] or "")):
            existing_ids[cid] = sl

    cipher_slugs = [str(r["slug"]).lower() for r in query(conn, "SELECT slug FROM ciphers") if len(str(r["slug"])) >= 4]

    items: List[Dict[str, Any]] = []
    counts = {"RECOMMEND_APPROVE": 0, "REVIEW_MANUALLY": 0, "DUPLICATE_IN_KB": 0, "LIKELY_OFFTOPIC": 0}

    for d in drafts:
        slug = str(d.get("slug") or "")
        title = str(d.get("title") or "")
        abstract = str(d.get("abstract") or "")
        url = str(d.get("url") or "")
        blob = f"{title} {abstract} {d.get('venue') or ''}".lower()

        dup_of: Optional[str] = None
        if slug in existing_slugs:
            dup_of = slug
        else:
            nt = _norm_title(title)
            if nt and nt in existing_titles:
                dup_of = existing_titles[nt]
            else:
                for cid in _canon_url_ids(url):
                    if cid in existing_ids:
                        dup_of = existing_ids[cid]
                        break

        matched_kw = [kw for kw in _SYM_KEYWORDS if kw in blob]
        matched_ciphers = [c for c in cipher_slugs if re.search(rf"\b{re.escape(c)}\b", blob)][:5]
        penalties = [kw for kw in _OFFTOPIC_PENALTIES if kw in blob]
        claimed_rounds = prior_art.extract_rounds_from_text(f"{title} {abstract}")

        score = 20 + min(60, len(matched_kw) * 14) + min(20, len(matched_ciphers) * 12) + (8 if claimed_rounds else 0)
        score -= min(45, len(penalties) * 22)
        score = max(0, min(100, int(score)))

        inf_cat, inf_sub, inf_basis = kb_sync.classify_paper_taxonomy({
            "slug": slug,
            "title": title,
            "abstract": abstract,
            "venue": d.get("venue") or "",
            "tags": d.get("tags") or [],
        })

        if dup_of:
            verdict = "DUPLICATE_IN_KB"
            tone = "warn"
            reason = f"已存在于本地知识库 (`{dup_of}`)，可直接忽略清理"
        elif score >= 55:
            verdict = "RECOMMEND_APPROVE"
            tone = "good"
            reason = f"对称密码高度相关（命中 {len(matched_kw)} 词 / 算法 {matched_ciphers or ['通用']}），推荐一键转正入库为 `{inf_cat}-{inf_sub}`"
        elif score >= 30:
            verdict = "REVIEW_MANUALLY"
            tone = "info"
            reason = f"中等相关度（{score}/100），建议快速浏览标题与链接后决定"
        else:
            verdict = "LIKELY_OFFTOPIC"
            tone = "warn"
            reason = f"对称密码相关性低（{score}/100" + (f"，命中偏题词 {penalties[:2]}" if penalties else "") + "），建议忽略清理"

        counts[verdict] += 1
        items.append({
            **d,
            "relevance_score": score,
            "triage_verdict": verdict,
            "triage_tone": tone,
            "triage_reason": reason,
            "duplicate_of": dup_of,
            "inferred_category": inf_cat,
            "inferred_subcategory": inf_sub,
            "inferred_basis": inf_basis,
            "matched_ciphers": matched_ciphers,
            "claimed_rounds": claimed_rounds,
        })

    order = {"RECOMMEND_APPROVE": 0, "REVIEW_MANUALLY": 1, "DUPLICATE_IN_KB": 2, "LIKELY_OFFTOPIC": 3}
    items.sort(key=lambda x: (order.get(x["triage_verdict"], 9), -x["relevance_score"]))

    return {
        "ok": True,
        "total": len(items),
        "counts": counts,
        "items": items,
    }


def batch_curate_inbox(
    conn: sqlite3.Connection,
    *,
    action: str = "dismiss_noise",
    inbox_path: Optional[Path] = None,
    user_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Batch-apply AI triage decisions (`dismiss_noise` or `approve_recommended`)."""
    act = (action or "").strip().lower()
    if act not in ("dismiss_noise", "approve_recommended"):
        return {"ok": False, "error": "action must be 'dismiss_noise' or 'approve_recommended'"}

    tri = triage_inbox_drafts(conn, inbox_path=inbox_path)
    processed: List[str] = []

    if act == "dismiss_noise":
        for it in tri["items"]:
            if it["triage_verdict"] in ("DUPLICATE_IN_KB", "LIKELY_OFFTOPIC"):
                res = prior_art.dismiss_inbox_draft(str(it["slug"]), inbox_path=inbox_path)
                if res.get("ok"):
                    processed.append(str(it["slug"]))
    else:
        src_path = inbox_path or literature.INBOX_PATH
        dst_path = user_path or literature.USER_PATH
        # Pre-write inferred category/subcategory before promoting
        raw_inbox = literature._load_papers(src_path)
        tri_map = {str(x["slug"]): x for x in tri["items"]}
        changed = False
        for p in raw_inbox:
            t = tri_map.get(str(p.get("slug") or ""))
            if t and t["triage_verdict"] == "RECOMMEND_APPROVE":
                p["category"] = t["inferred_category"]
                p["subcategory"] = t["inferred_subcategory"]
                changed = True
        if changed:
            literature._write_papers(src_path, raw_inbox)
        for it in tri["items"]:
            if it["triage_verdict"] == "RECOMMEND_APPROVE":
                res = prior_art.approve_inbox_draft(conn, str(it["slug"]), inbox_path=src_path, user_path=dst_path)
                if res.get("ok"):
                    processed.append(str(it["slug"]))

    remaining = len(prior_art.list_inbox_drafts(inbox_path=inbox_path))
    return {
        "ok": True,
        "action": act,
        "processed_count": len(processed),
        "processed_slugs": processed,
        "remaining_drafts": remaining,
    }
