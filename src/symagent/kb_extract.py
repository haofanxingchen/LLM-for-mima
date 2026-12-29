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
from .agent.llm import LLMClient, LLMError, chat_json_safe, create_llm_client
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
    client, used_model = create_llm_client(LLMClient, llm, tier="fast", timeout=int(timeout))
    try:
        data, parsed_obj, text = chat_json_safe(
            client,
            [{"role": "system", "content": EXTRACT_PROMPT},
             {"role": "user", "content": json.dumps(context, ensure_ascii=False)}],
            temperature=0.1,
            max_tokens=min(int(llm.get("max_tokens", 8192)), max(512, budget_tokens)),
        )
    except LLMError as exc:
        return [], str(exc)
    usage.record_usage(conn, llm.get("provider"), used_model, "kb_extract", data)
    parsed = parsed_obj if isinstance(parsed_obj, dict) else (_parse_json(text) or {})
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


def compare_candidate_with_kb(conn: sqlite3.Connection, candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Compare a proposed attack-record candidate against existing verified KB best rounds."""
    cslug = str(candidate.get("cipher_slug") or "").strip().lower()
    atype = str(candidate.get("attack_type") or "").strip().lower()
    cand_rounds = candidate.get("rounds_broken") or candidate.get("distinguisher_rounds")

    cipher_row = query_one(conn, "SELECT id, slug, name, rounds FROM ciphers WHERE slug=?", (cslug,))
    if not cipher_row:
        return {
            "cipher_found": False,
            "existing_best_rounds": None,
            "existing_same_type_best_rounds": None,
            "delta_rounds": None,
            "diff_status": "unknown_cipher",
            "summary": f"KB 中未找到算法 {cslug}",
        }

    rows = query(
        conn,
        "SELECT id, attack_type, rounds_broken, distinguisher_rounds, time_log2, data_log2, source_slug, year "
        "FROM attacks WHERE cipher_slug=?",
        (cslug,),
    )
    overall_best: Optional[int] = None
    overall_best_src: Optional[str] = None
    same_type_best: Optional[int] = None
    same_type_src: Optional[str] = None

    for r in rows:
        rr = r["rounds_broken"] if r["rounds_broken"] is not None else r["distinguisher_rounds"]
        if rr is None:
            continue
        rr_i = int(rr)
        if overall_best is None or rr_i > overall_best:
            overall_best = rr_i
            overall_best_src = r["source_slug"]
        if str(r["attack_type"] or "").lower() == atype:
            if same_type_best is None or rr_i > same_type_best:
                same_type_best = rr_i
                same_type_src = r["source_slug"]

    dup = find_duplicate(conn, candidate)
    delta_overall = (int(cand_rounds) - overall_best) if (cand_rounds is not None and overall_best is not None) else None
    delta_same = (int(cand_rounds) - same_type_best) if (cand_rounds is not None and same_type_best is not None) else None

    if dup:
        status = "duplicate"
        msg = f"与既有攻击 #{dup['id']} ({dup.get('source_slug') or '-'}) 重复"
    elif overall_best is None:
        status = "new_cipher_coverage"
        msg = f"{cipher_row['name']} 尚无攻击记录，新增 {cand_rounds}r ({atype})"
    elif delta_overall is not None and delta_overall > 0:
        status = "new_record"
        msg = f"🔥 刷新全算法最优轮数：+{delta_overall}r（{overall_best}r → {cand_rounds}r，原纪录 {overall_best_src or '-'}）"
    elif delta_same is not None and delta_same > 0:
        status = "improves_attack_type"
        msg = f"⬆️ 刷新 {atype} 同类最优：+{delta_same}r（{same_type_best}r → {cand_rounds}r）"
    else:
        status = "matches_or_below"
        msg = f"未超既有全局最优 {overall_best}r（同类型最优 {same_type_best if same_type_best is not None else '-'}r），可用于复杂度/模型对照"

    return {
        "cipher_found": True,
        "cipher_name": cipher_row["name"],
        "total_rounds": cipher_row["rounds"],
        "candidate_rounds": cand_rounds,
        "existing_best_rounds": overall_best,
        "existing_best_source": overall_best_src,
        "existing_same_type_best_rounds": same_type_best,
        "existing_same_type_source": same_type_src,
        "delta_rounds": delta_overall,
        "delta_same_type": delta_same,
        "duplicate_id": dup["id"] if dup else None,
        "diff_status": status,
        "summary": msg,
    }


def extract_from_library_paper(
    conn: sqlite3.Connection,
    paper_id: str,
    *,
    mode: str = "auto",
    apply: bool = False,
    candidates_path: Optional[str] = None,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    """Full-text PDF/MD/TXT library paper -> structured attack-record candidates + live KB best-rounds diff.

    Always keeps candidates ``verified: false`` and never writes into ``attacks`` automatically.
    """
    from . import library as library_lib

    paper = library_lib.get_paper(conn, paper_id)
    if not paper:
        return {"ok": False, "error": f"library paper not found: {paper_id}", "records": [], "duplicates": [], "errors": []}

    pages = query(
        conn,
        "SELECT page, text FROM library_pages WHERE paper_id=? ORDER BY page ASC",
        (paper["paper_id"],),
    )
    kw_re = re.compile(
        r"\b(round|rounds|attack|distinguisher|key[- ]?recovery|differential|linear|integral|impossible|"
        r"boomerang|mitm|collision|preimage|cube|complexity|time|data|memory)\b|2\^\d+|轮|区分器|密钥恢复|复杂度",
        re.IGNORECASE,
    )
    selected_chunks: List[str] = []
    page_texts: Dict[int, str] = {}
    used_chars = 0
    for idx, p in enumerate(pages):
        pno = int(p["page"])
        ptxt = str(p["text"] or "").strip()
        page_texts[pno] = ptxt
        if not ptxt:
            continue
        if idx < 2 or kw_re.search(ptxt):
            chunk = f"[Page {pno}]\n{ptxt[:2200]}"
            if used_chars + len(chunk) <= 10500:
                selected_chunks.append(chunk)
                used_chars += len(chunk)

    combined_text = "\n\n".join(selected_chunks) if selected_chunks else str(paper.get("fulltext") or "")[:9000]
    synthetic_paper = {
        "slug": paper.get("paper_slug") or f"lib-{str(paper['paper_id'])[:12]}",
        "title": paper.get("title") or paper.get("filename") or "Untitled Library Paper",
        "year": paper.get("year"),
        "venue": paper.get("venue") or "library-pdf",
        "abstract": combined_text,
    }
    ciphers = _cipher_index(conn)
    raw: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    engine_used = "heuristic"

    if mode in ("auto", "llm"):
        raw, err = _call_llm(conn, synthetic_paper, ciphers, timeout=timeout, budget_tokens=3000)
        if mode == "llm" and err:
            errors.append({"paper": synthetic_paper["slug"], "error": err})
        elif raw:
            engine_used = "llm"
        elif mode == "auto":
            raw = heuristic_extract(synthetic_paper, ciphers)
            if err and not raw:
                errors.append({"paper": synthetic_paper["slug"], "error": err})
    else:
        raw = heuristic_extract(synthetic_paper, ciphers)

    def _find_source_page(quote: str) -> Optional[int]:
        q_snip = " ".join((quote or "").split())[:60].lower()
        if not q_snip:
            return 1 if page_texts else None
        for pno, txt in page_texts.items():
            if q_snip[:28] in " ".join(txt.split()).lower():
                return pno
        return 1 if page_texts else None

    records: List[Dict[str, Any]] = []
    duplicates: List[Dict[str, Any]] = []
    for cand in raw:
        val = validate_record(cand, ciphers, synthetic_paper)
        if not val["ok"]:
            errors.append({"paper": synthetic_paper["slug"], "cipher": cand.get("cipher_slug"), "errors": val["errors"]})
            continue
        rec = val["record"]
        rec["extracted_by"] = engine_used
        rec["library_paper_id"] = paper["paper_id"]
        rec["source_page"] = _find_source_page(rec.get("quote") or "")
        rec["kb_diff"] = compare_candidate_with_kb(conn, rec)
        if rec["kb_diff"].get("diff_status") == "duplicate":
            rec["duplicate_of"] = rec["kb_diff"].get("duplicate_id")
            duplicates.append(rec)
        else:
            records.append(rec)

    out: Dict[str, Any] = {
        "ok": True,
        "paper_id": paper["paper_id"],
        "paper_title": paper.get("title"),
        "pages_scanned": len(selected_chunks),
        "total_pages": paper.get("total_pages"),
        "engine": engine_used,
        "records": records,
        "duplicates": duplicates,
        "errors": errors,
        "new_record_count": sum(1 for r in records if (r.get("kb_diff") or {}).get("diff_status") == "new_record"),
    }
    if apply and records:
        out["candidates"] = append_candidates(records, Path(candidates_path) if candidates_path else None)
    return out
