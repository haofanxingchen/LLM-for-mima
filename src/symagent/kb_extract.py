"""LLM/heuristic extraction of structured attack records from paper abstracts.

The knowledge base bottleneck is no longer "add another table"; it is turning
scattered papers into reviewable structured records.  This module proposes
candidate attack records from abstracts:

    paper -> extraction prompt -> schema validation -> candidates.yaml
          -> human review -> (manually) collected.yaml -> ingest

Hard boundaries:

- candidates are always ``verified: false`` and never enter the ``attacks`` table
  automatically;
- a quote from the source is kept for every LLM-extracted field group;
- the heuristic mode is deliberately conservative and is only a fallback.

The workflow mirrors DKG's "locate & rewrite -> triple extraction -> knowledge
fusion" idea (ePrint 2026/2838), reduced to a single attack schema.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from . import evidence, usage
from .agent.llm import LLMClient, LLMError
from .config import KB_DIR, load_config
from .db import jload, query, query_one

CANDIDATES_PATH = KB_DIR / "benchmarks" / "candidates.yaml"
PROMOTED_PATH = KB_DIR / "benchmarks" / "promoted.yaml"

ATTACK_TYPES = {
    "differential", "linear", "differential-linear", "integral", "impossible-differential",
    "boomerang", "rectangle", "meet-in-the-middle", "mitm", "algebraic", "cube",
    "rotational", "related-key", "biclique", "slide", "invariant-subspace",
    "neural", "statistical",
    # Hash / sponge attacks
    "collision", "near-collision", "preimage", "second-preimage",
    "chosen-prefix-collision", "length-extension", "herding",
    "other",
}

TYPE_ALIASES = {
    "impossible": "impossible-differential",
    "id": "impossible-differential",
    "mitm": "meet-in-the-middle",
    "meet in the middle": "meet-in-the-middle",
    "diff-linear": "differential-linear",
    "differential linear": "differential-linear",
    "near collision": "near-collision",
    "near-collision": "near-collision",
    "second preimage": "second-preimage",
    "second-preimage": "second-preimage",
    "chosen prefix collision": "chosen-prefix-collision",
    "chosen-prefix": "chosen-prefix-collision",
    "length extension": "length-extension",
}

EXTRACT_PROMPT = """你是 SymAgent 的文献结构化抽取器。任务：从论文标题/摘要中抽取**攻击记录候选**。

只输出 JSON，不输出 Markdown：
{
  "records": [
    {
      "cipher_slug": "必须使用给定算法列表中的 slug",
      "variant": "如 PRESENT-80 / SPECK32/64；未知填 null",
      "attack_type": "differential|linear|differential-linear|integral|impossible-differential|boomerang|rectangle|meet-in-the-middle|biclique|algebraic|cube|rotational|related-key|collision|near-collision|preimage|second-preimage|chosen-prefix-collision|length-extension|herding|other",
      "model": "single-key|related-key|CPA|KPA|CCA|known-plaintext|...",
      "distinguisher_rounds": null,
      "rounds_broken": null,
      "total_rounds": null,
      "time_log2": null,
      "data_log2": null,
      "memory_log2": null,
      "probability_log2": null,
      "quote": "摘要中支持这些数字的原文片段（必须逐字摘录）",
      "confidence": 0.0
    }
  ]
}

硬约束：
- 摘要可能是中文；“6 轮”要写成 6，“约 2^47.82”写成 47.82，不确定填 null；
- 不得把总轮数、区分器轮数、密钥恢复轮数混用；
- “2^x”若是碰撞/攻击代价，填 time_log2=x；只有明确写 data/memory/probability 才填对应字段；
- 不得编造 cipher/variant/年份；
- SHA3-224/256/384/512、SHAKE128/256、Keccak 统一用 cipher_slug=sha3，variant 填具体名称；
- 碰撞/近碰撞/原像/第二原像分别用 attack_type=collision/near-collision/preimage/second-preimage；
- 只要摘要明确给出“轮数 + 攻击类型/结果”就应抽取；完全没有具体攻击结果时才返回 {"records": []}；
- quote 必须来自输入摘要，不能改写；
- 这是候选记录，不是已核验事实。"""


def _slugify(text: str) -> str:
    value = re.sub(r"[^0-9A-Za-z]+", "-", str(text or "").lower()).strip("-")
    return value[:60] or "candidate"


def _paper_query(conn: sqlite3.Connection, paper: Optional[str] = None,
                 query_text: Optional[str] = None, limit: int = 10) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM papers WHERE abstract IS NOT NULL AND LENGTH(abstract) >= 80"
    params: list = []
    if paper:
        sql += " AND (slug=? OR title LIKE ?)"
        params.extend([paper, f"%{paper}%"])
    elif query_text:
        terms = [t for t in re.split(r"\s+", query_text.strip()) if t]
        if terms:
            sql += " AND (" + " OR ".join("(title LIKE ? OR abstract LIKE ?)" for _ in terms) + ")"
            for term in terms:
                params.extend([f"%{term}%", f"%{term}%"])
    sql += " ORDER BY year DESC, id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [dict(r) for r in query(conn, sql, params)]


def _cipher_index(conn: sqlite3.Connection) -> Dict[str, List[str]]:
    return {
        str(r["slug"]): [str(r["name"]), str(r["slug"])]
        for r in query(conn, "SELECT slug,name FROM ciphers")
    }


def _parse_json(text: str) -> Optional[Dict[str, Any]]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:].strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            data = json.loads(text[start:end + 1])
        except json.JSONDecodeError:
            return None
    return data if isinstance(data, dict) else None


def _norm_type(value: Any) -> Optional[str]:
    text = str(value or "").strip().lower()
    text = TYPE_ALIASES.get(text, text)
    text = text.replace("_", "-")
    return text if text in ATTACK_TYPES else None


def _as_int(value: Any, low: int = 0, high: int = 200) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return None
    if not low <= number <= high:
        return None
    return number


def _as_float(value: Any, low: float = -1000.0, high: float = 1000.0) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        number = float(str(value).replace("−", "-").replace("^", "").strip())
    except (TypeError, ValueError):
        return None
    if not low <= number <= high:
        return None
    return number


def validate_record(record: Dict[str, Any], ciphers: Dict[str, List[str]],
                    paper: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    errors: List[str] = []
    cipher = str(record.get("cipher_slug") or "").strip().lower()
    if cipher not in ciphers:
        errors.append(f"unknown cipher_slug: {cipher or '<empty>'}")
    attack_type = _norm_type(record.get("attack_type"))
    if not attack_type:
        errors.append(f"unknown attack_type: {record.get('attack_type')}")
    rounds_broken = _as_int(record.get("rounds_broken"))
    distinguisher_rounds = _as_int(record.get("distinguisher_rounds"))
    total_rounds = _as_int(record.get("total_rounds"))
    if rounds_broken is None and distinguisher_rounds is None:
        errors.append("at least one of rounds_broken / distinguisher_rounds is required")
    if total_rounds is not None and rounds_broken is not None and rounds_broken > total_rounds:
        errors.append("rounds_broken > total_rounds")
    quote = " ".join(str(record.get("quote") or "").split())[:1200]
    if not quote:
        errors.append("quote is required")
    confidence = _as_float(record.get("confidence"))
    if confidence is None:
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    payload = {
        "cipher_slug": cipher,
        "variant": (str(record.get("variant")).strip() if record.get("variant") else None),
        "attack_type": attack_type,
        "model": (str(record.get("model")).strip() if record.get("model") else None),
        "distinguisher_rounds": distinguisher_rounds,
        "rounds_broken": rounds_broken,
        "total_rounds": total_rounds,
        "time_log2": _as_float(record.get("time_log2")),
        "data_log2": _as_float(record.get("data_log2")),
        "memory_log2": _as_float(record.get("memory_log2")),
        "probability_log2": _as_float(record.get("probability_log2")),
        "quote": quote,
        "confidence": round(confidence, 3),
        "verified": False,
        "status": "pending",
    }
    if paper:
        payload["source_slug"] = paper.get("slug")
        payload["year"] = paper.get("year")
        payload["paper_title"] = paper.get("title")
    return {"ok": not errors, "errors": errors, "record": payload}


def _call_llm(conn: sqlite3.Connection, paper: Dict[str, Any], ciphers: Dict[str, List[str]],
              timeout: float = 120.0, budget_tokens: int = 2500) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    cfg = load_config()
    llm = cfg.get("llm", {})
    if not (llm.get("api_key") and llm.get("model")):
        return [], "LLM not configured"
    context = {
        "allowed_ciphers": sorted(ciphers),
        "paper": {
            "slug": paper.get("slug"),
            "title": paper.get("title"),
            "year": paper.get("year"),
            "venue": paper.get("venue"),
            "abstract": (paper.get("abstract") or "")[:6000],
        },
    }
    client = LLMClient(llm.get("base_url", ""), llm.get("api_key", ""),
                       llm.get("model", ""), timeout=int(timeout))
    try:
        data = client.chat(
            [{"role": "system", "content": EXTRACT_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.1,
            max_tokens=min(int(llm.get("max_tokens", 4096)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return [], str(exc)
    usage.record_usage(conn, llm.get("provider"), llm.get("model"), "kb_extract", data)
    text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
    parsed = _parse_json(text) or {}
    records = parsed.get("records") or []
    return [r for r in records if isinstance(r, dict)], None


def _sentences(text: str) -> List[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?。！？])\s+|\n+", text or "") if s.strip()]


def heuristic_extract(paper: Dict[str, Any], ciphers: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """Conservative regex fallback used when no LLM is configured."""
    abstract = str(paper.get("abstract") or "")
    if len(abstract) < 80:
        return []
    sentences = _sentences(abstract)
    records: List[Dict[str, Any]] = []
    type_keywords = [
        ("near-collision", ("near-collision", "near collision")),
        ("chosen-prefix-collision", ("chosen-prefix collision", "chosen-prefix-collision")),
        ("second-preimage", ("second preimage", "second-preimage")),
        ("preimage", ("preimage attack", "preimage")),
        ("collision", ("collision attack", "collision", "colliding")),
        ("impossible-differential", ("impossible differential", "impossible-differential")),
        ("differential-linear", ("differential-linear", "differential linear")),
        ("meet-in-the-middle", ("meet-in-the-middle", "meet in the middle", "mitm")),
        ("boomerang", ("boomerang",)),
        ("rectangle", ("rectangle",)),
        ("integral", ("integral", "square attack")),
        ("biclique", ("biclique",)),
        ("algebraic", ("algebraic",)),
        ("cube", ("cube attack", "cube cryptanalysis")),
        ("rotational", ("rotational",)),
        ("related-key", ("related-key", "related key")),
        ("linear", ("linear cryptanalysis", "linear hull", "linear attack")),
        ("differential", ("differential cryptanalysis", "differential attack", "differential distinguisher")),
    ]
    lower = abstract.lower()
    attack_type = "other"
    for name, keys in type_keywords:
        if any(key in lower for key in keys):
            attack_type = name
            break
    for slug, names in ciphers.items():
        hit = None
        for name in names:
            if len(name) < 3:
                continue
            if re.search(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", abstract, re.I):
                hit = name
                break
        if not hit:
            continue
        quote = ""
        rounds = None
        for sentence in sentences:
            if not re.search(rf"(?<![A-Za-z0-9]){re.escape(hit)}(?![A-Za-z0-9])", sentence, re.I):
                continue
            matches = [int(x) for x in re.findall(
                r"(\d{1,2})\s*(?:-|–|to)?\s*round", sentence, re.I
            )]
            if not matches:
                continue
            # Skip negated/contrast sentences such as "this is not a 5-round
            # attack on DES"; they would otherwise become false candidates.
            if re.search(r"\b(?:not|no|cannot|without|never)\b|不|非|未", sentence, re.I):
                continue
            quote = sentence
            rounds = max(matches)
            break
        if not quote or rounds is None:
            # A cipher mentioned without a round count is too weak for a
            # structured attack record; leave it for the LLM/human pass.
            continue
        # Only keep records with an explicit round count; this suppresses most
        # generic "we improve differential cryptanalysis" abstracts.
        time_log2 = data_log2 = memory_log2 = probability_log2 = None
        for label, pattern in (
            ("time", r"time[^.]{0,60}?2\^\{?([0-9.]+)"),
            ("data", r"data[^.]{0,60}?2\^\{?([0-9.]+)"),
            ("memory", r"memory[^.]{0,60}?2\^\{?([0-9.]+)"),
            ("probability", r"probability[^.]{0,60}?2\^\{?(-?[0-9.]+)"),
        ):
            match = re.search(pattern, abstract, re.I)
            if match:
                value = _as_float(match.group(1))
                if label == "time":
                    time_log2 = value
                elif label == "data":
                    data_log2 = value
                elif label == "memory":
                    memory_log2 = value
                else:
                    probability_log2 = value
        records.append({
            "cipher_slug": slug,
            "variant": None,
            "attack_type": attack_type,
            "model": None,
            "distinguisher_rounds": rounds,
            "rounds_broken": None,
            "total_rounds": None,
            "time_log2": time_log2,
            "data_log2": data_log2,
            "memory_log2": memory_log2,
            "probability_log2": probability_log2,
            "quote": quote[:1200],
            "confidence": 0.35,
            "verified": False,
            "status": "pending",
        })
    return records


def _load_candidates(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return []
    return [c for c in doc.get("candidates", []) if isinstance(c, dict)]


def _save_candidates(path: Path, items: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump({"candidates": items}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


def append_candidates(records: List[Dict[str, Any]], path: Optional[Path] = None) -> Dict[str, Any]:
    path = Path(path or CANDIDATES_PATH)
    items = _load_candidates(path)
    seen = {
        (
            item.get("source_slug"), item.get("cipher_slug"), item.get("variant"),
            item.get("attack_type"), item.get("rounds_broken"),
            item.get("distinguisher_rounds"),
        )
        for item in items
    }
    added = 0
    for record in records:
        key = (
            record.get("source_slug"), record.get("cipher_slug"), record.get("variant"),
            record.get("attack_type"), record.get("rounds_broken"),
            record.get("distinguisher_rounds"),
        )
        if key in seen:
            continue
        item = dict(record)
        item["id"] = f"cand-{dt.datetime.now().strftime('%Y%m%d%H%M%S')}-{added + 1:03d}"
        item["created_at"] = dt.datetime.now().isoformat(timespec="seconds")
        item["review_status"] = "pending"
        items.append(item)
        seen.add(key)
        added += 1
    _save_candidates(path, items)
    return {"path": str(path), "added": added, "total": len(items)}


def list_candidates(path: Optional[Path] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
    items = _load_candidates(Path(path or CANDIDATES_PATH))
    if status:
        items = [item for item in items if item.get("review_status") == status]
    return items


def _norm_variant(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-")


def find_duplicate(conn: sqlite3.Connection, record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return an existing attack record with the same key, if any."""
    sql = (
        "SELECT id,cipher_slug,variant,attack_type,rounds_broken,distinguisher_rounds,"
        "total_rounds,time_log2,source_slug,year,verified FROM attacks "
        "WHERE cipher_slug=? AND attack_type=? "
        "AND (COALESCE(?, '')='' OR LOWER(COALESCE(variant,''))=LOWER(?)) "
        "AND COALESCE(rounds_broken,-1)=COALESCE(?,-1) "
        "AND COALESCE(distinguisher_rounds,-1)=COALESCE(?,-1) "
        "ORDER BY verified DESC, id LIMIT 1"
    )
    variant = _norm_variant(record.get("variant"))
    rows = query(
        conn,
        sql,
        (
            str(record.get("cipher_slug") or "").lower(),
            str(record.get("attack_type") or "").lower(),
            variant,
            variant,
            record.get("rounds_broken"),
            record.get("distinguisher_rounds"),
        ),
    )
    return dict(rows[0]) if rows else None


def annotate_duplicates(conn: sqlite3.Connection, path: Optional[Path] = None) -> Dict[str, Any]:
    """Mark candidates already present in the attacks table.

    This is deliberately separate from removal: the reviewer can see that the
    extraction duplicate was found and why it was not added to the queue.
    """
    candidates_path = Path(path or CANDIDATES_PATH)
    items = _load_candidates(candidates_path)
    marked = 0
    for item in items:
        if item.get("review_status") in ("promoted", "rejected"):
            continue
        duplicate = find_duplicate(conn, item)
        if duplicate:
            item["duplicate_of"] = duplicate["id"]
            item["duplicate_source"] = duplicate.get("source_slug")
            item["review_status"] = "duplicate"
            item["review_notes"] = (
                f"already in attacks #{duplicate['id']} "
                f"({duplicate.get('source_slug')}); not promoted"
            )
            item["reviewed_at"] = dt.datetime.now().isoformat(timespec="seconds")
            marked += 1
        elif item.get("review_status") == "duplicate":
            # A previous annotation may be stale after a KB repair.
            item["review_status"] = "pending"
            item.pop("duplicate_of", None)
            item.pop("duplicate_source", None)
    _save_candidates(candidates_path, items)
    return {
        "path": str(candidates_path),
        "marked_duplicate": marked,
        "duplicate": sum(1 for item in items if item.get("review_status") == "duplicate"),
        "pending": sum(1 for item in items if item.get("review_status") == "pending"),
    }


def _load_promoted(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        return []
    return [a for a in doc.get("attacks", []) if isinstance(a, dict)]


def review_candidate(candidate_id: str, action: str, note: str = "",
                     path: Optional[Path] = None,
                     promoted_path: Optional[Path] = None) -> Dict[str, Any]:
    """Promote/reject a candidate without ever marking it verified.

    Promotion appends the candidate to ``kb/benchmarks/promoted.yaml`` with
    ``verified: false``.  A human still has to read the paper and change
    ``verified``/fields in the curated YAML; this only completes the review
    workflow and prevents candidates from silently disappearing.
    """
    action = str(action).lower()
    if action not in ("promote", "reject"):
        raise ValueError("action must be promote or reject")
    candidates_path = Path(path or CANDIDATES_PATH)
    items = _load_candidates(candidates_path)
    target = None
    for item in items:
        if str(item.get("id")) == str(candidate_id):
            target = item
            break
    if not target:
        raise ValueError(f"candidate not found: {candidate_id}")
    if target.get("review_status") in ("promoted", "rejected"):
        raise ValueError(f"candidate already reviewed: {candidate_id} ({target.get('review_status')})")
    if action == "promote" and target.get("duplicate_of"):
        raise ValueError(
            f"candidate duplicates attacks #{target['duplicate_of']}; reject or edit it first"
        )

    target["review_status"] = "promoted" if action == "promote" else "rejected"
    target["review_notes"] = note
    target["reviewed_at"] = dt.datetime.now().isoformat(timespec="seconds")
    promoted = None
    promoted_target = Path(promoted_path or PROMOTED_PATH)
    if action == "promote":
        record = {
            "cipher_slug": target.get("cipher_slug"),
            "variant": target.get("variant"),
            "attack_type": target.get("attack_type"),
            "model": target.get("model"),
            "distinguisher_rounds": target.get("distinguisher_rounds"),
            "rounds_broken": target.get("rounds_broken"),
            "total_rounds": target.get("total_rounds"),
            "time_log2": target.get("time_log2"),
            "data_log2": target.get("data_log2"),
            "memory_log2": target.get("memory_log2"),
            "probability_log2": target.get("probability_log2"),
            "source_slug": target.get("source_slug"),
            "year": target.get("year"),
            "verified": False,
            "notes": (
                f"promoted from {candidate_id}; quote: {str(target.get('quote') or '')[:500]}; "
                f"review note: {note or '-'}"
            ),
        }
        attacks = _load_promoted(promoted_target)
        key = (
            record.get("source_slug"), record.get("cipher_slug"), record.get("variant"),
            record.get("attack_type"), record.get("rounds_broken"),
            record.get("distinguisher_rounds"),
        )
        existing = {
            (a.get("source_slug"), a.get("cipher_slug"), a.get("variant"), a.get("attack_type"),
             a.get("rounds_broken"), a.get("distinguisher_rounds"))
            for a in attacks
        }
        if key not in existing:
            attacks.append(record)
            promoted_target.parent.mkdir(parents=True, exist_ok=True)
            promoted_target.write_text(
                yaml.safe_dump({"attacks": attacks}, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
        promoted = record
    _save_candidates(candidates_path, items)
    return {
        "ok": True,
        "candidate": target,
        "promoted_record": promoted,
        "candidates_path": str(candidates_path),
        "promoted_path": str(promoted_target) if action == "promote" else None,
    }


def run(conn: sqlite3.Connection, paper: Optional[str] = None, limit: int = 10,
        query_text: Optional[str] = None, mode: str = "auto", apply: bool = False,
        out: Optional[str] = None, timeout: float = 120.0,
        budget_tokens: int = 2500, candidates_path: Optional[str] = None) -> Dict[str, Any]:
    """Extract attack-record candidates from a paper or a recent-paper slice."""
    ciphers = _cipher_index(conn)
    papers = _paper_query(conn, paper=paper, query_text=query_text, limit=limit)
    if not papers:
        return {"ok": False, "error": "no papers with abstracts matched", "records": [], "errors": []}
    records: List[Dict[str, Any]] = []
    duplicates: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    engine_used = "heuristic"
    for item in papers:
        raw: List[Dict[str, Any]] = []
        engine = mode
        if mode in ("auto", "llm"):
            raw, error = _call_llm(conn, item, ciphers, timeout=timeout, budget_tokens=budget_tokens)
            if mode == "llm" and error:
                errors.append({"paper": item.get("slug"), "error": error})
                continue
            if raw:
                engine_used = "llm"
            elif mode == "auto":
                raw = heuristic_extract(item, ciphers)
            if error and not raw:
                errors.append({"paper": item.get("slug"), "error": error})
        else:
            engine_used = "heuristic"
            raw = heuristic_extract(item, ciphers)
        for candidate in raw:
            validation = validate_record(candidate, ciphers, item)
            if validation["ok"]:
                candidate = validation["record"]
                candidate["extracted_by"] = engine_used
                candidate["extraction_model"] = (
                    load_config().get("llm", {}).get("model") if engine_used == "llm" else "regex"
                )
                duplicate = find_duplicate(conn, candidate)
                if duplicate:
                    candidate["duplicate_of"] = duplicate["id"]
                    candidate["duplicate_source"] = duplicate.get("source_slug")
                    duplicates.append(candidate)
                    continue
                records.append(candidate)
            else:
                errors.append({
                    "paper": item.get("slug"), "cipher": candidate.get("cipher_slug"),
                    "errors": validation["errors"], "raw": candidate,
                })

    output = {"ok": True, "papers": len(papers), "records": records,
              "duplicates": duplicates, "errors": errors, "engine": engine_used}
    if apply:
        output["candidates"] = append_candidates(
            records, Path(candidates_path) if candidates_path else None
        )
    report = to_markdown(output)
    if out:
        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(report, encoding="utf-8")
        output["path"] = str(target)
        try:
            output["evidence_id"] = evidence.record_evidence(
                conn, "kb_extraction", payload={"papers": len(papers), "records": len(records),
                                                "errors": len(errors), "engine": engine_used},
                path=str(target), snapshot=True,
            )
        except Exception:
            pass
    output["markdown"] = report
    return output


def to_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# 文献结构化抽取候选",
        "",
        f"- 生成时间：{dt.datetime.now().isoformat(timespec='seconds')}",
        f"- 论文数：{result.get('papers', 0)}；新候选：{len(result.get('records') or [])}；"
        f"已存在：{len(result.get('duplicates') or [])}；"
        f"拒绝：{len(result.get('errors') or [])}；引擎：{result.get('engine')}",
        "",
        "> 这些记录全部是 `verified: false` 的候选。抽取不等于核验；必须回原文核对数字、口径和出处。",
        "",
        "## 候选记录",
        "",
        "| 算法 | 类型 | 区分器/攻破轮 | Time | Data | 概率 | 置信度 | 出处 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for item in result.get("records") or []:
        lines.append(
            f"| {item.get('cipher_slug')} | {item.get('attack_type')} | "
            f"{item.get('distinguisher_rounds') or '-'}/{item.get('rounds_broken') or '-'} | "
            f"{_fmt_num(item.get('time_log2'))} | {_fmt_num(item.get('data_log2'))} | "
            f"{_fmt_num(item.get('probability_log2'))} | {item.get('confidence')} | "
            f"{item.get('source_slug')} |"
        )
    if result.get("duplicates"):
        lines.extend(["", "## 已存在于 attacks 表（不重复加入）", "",
                      "| 算法 | 变体 | 类型 | 轮 | 已存在 # | 出处 |",
                      "| --- | --- | --- | ---: | ---: | --- |"])
        for item in result["duplicates"]:
            lines.append(
                f"| {item.get('cipher_slug')} | {item.get('variant') or '-'} | "
                f"{item.get('attack_type')} | {item.get('rounds_broken') or item.get('distinguisher_rounds') or '-'} | "
                f"#{item.get('duplicate_of')} | {item.get('duplicate_source') or '-'} |"
            )
    lines.extend(["", "## 原文摘录", ""])
    for item in result.get("records") or []:
        lines.append(f"### {item.get('cipher_slug')} / {item.get('attack_type')} / {item.get('source_slug')}")
        lines.append("")
        lines.append(f"> {item.get('quote')}")
        lines.append("")
    if result.get("errors"):
        lines.extend(["## 被拒绝的候选", ""])
        for item in result["errors"]:
            lines.append(f"- `{item.get('paper')}`：{item.get('error') or item.get('errors')}")
        lines.append("")
    lines.extend([
        "## 下一步",
        "",
        "```powershell",
        "symagent kb-extract --paper <slug> --apply",
        "symagent kb-candidates --status pending",
        "```",
        "",
        "人工核对后，把确认的记录合并到 `kb/benchmarks/collected.yaml`，再 `symagent ingest`。"
        "平台不会自动把候选写入 `attacks` 表，也不会自动设置 `verified: true`。",
        "",
    ])
    return "\n".join(lines)


def _fmt_num(value: Any) -> str:
    if value is None:
        return "-"
    try:
        return f"{float(value):.2f}"
    except (TypeError, ValueError):
        return str(value)
