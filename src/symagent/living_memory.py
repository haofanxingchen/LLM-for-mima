"""Four-layer bounded living memory (adapted from CipherLab's collective memory).

The immutable audit trail stays in SQLite (``experiments``/``evidence``/
``research_memory``).  This module maintains a small set of Markdown files that
agent roles share between wakes, each with a hard UTF-8 byte cap so injected
context never silently truncates:

- ``PRIMITIVES.md``     (4 KB)  representation-agnostic facts, visible to clean-room roles
- ``SYMBOLIC_CARDS.md`` (8 KB)  K1 lemmas / K2 techniques / K3 verified results
- ``GRAVEYARD.md``      (3 KB)  falsified dead ends & scoped lower bounds
- ``ASSUMPTIONS.md``    (2.5 KB) shared untested assumptions (inversion targets)
- ``ACTIVE_LEDGER.md``  (4 KB)  active tracks vs solver bottlenecks
- ``CAMPAIGN_SUMMARY.md`` (4 KB) milestone scorecard
- ``ARCHIVE_LOG.md``    (uncapped) cold archive, never auto-injected
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

from .config import DATA_DIR, KB_DIR
from .db import query

MEMORY_FILES: Dict[str, Dict[str, Any]] = {
    "PRIMITIVES": {
        "file": "PRIMITIVES.md",
        "cap": 4096,
        "visibility": "clean_room",
        "title": "已验证原语与可复用工具（硬上限 4 KB）",
        "header": (
            "# 已验证原语与可复用工具（硬上限 4 KB）\n\n"
            "> 与表示无关的数学事实、测试向量/硬件基准、已验证归约和可复用入口（`path::symbol`）。\n"
            "> **隔离规则**：这里不写活跃攻击路线和文献攻击配方（clean_room 角色会读取本文件）。\n\n"
        ),
    },
    "SYMBOLIC_CARDS": {
        "file": "SYMBOLIC_CARDS.md",
        "cap": 8192,
        "visibility": "standard",
        "title": "AI 原生符号卡 K1/K2/K3（硬上限 8 KB）",
        "header": (
            "# AI 原生符号知识卡：K1 / K2 / K3（硬上限 8 KB）\n\n"
            "> 由知识整理员（steward）维护；Verified 与 Candidate / Revoked 必须分开标注。\n\n"
            "## K1 — 数学引理\n\n"
            "## K2 — 结构技巧\n\n"
            "## K3 — 已验证实例结果\n\n"
            "## Revoked / Needs-Recheck\n\n"
        ),
    },
    "GRAVEYARD": {
        "file": "GRAVEYARD.md",
        "cap": 3072,
        "visibility": "clean_room",
        "title": "已证伪死路与有范围下界（硬上限 3 KB）",
        "header": (
            "# 已证伪死路与有范围下界（硬上限 3 KB）\n\n"
            "> 一行一条：`[方法 + 显式假设] -> 验证下界 (#来源)`。\n"
            "> 只记录具体失败的 `(方法, 设定)`，不要把有效的局部原语一起埋掉。\n\n"
        ),
    },
    "ASSUMPTIONS": {
        "file": "ASSUMPTIONS.md",
        "cap": 2560,
        "visibility": "clean_room",
        "title": "共享未证伪假设（硬上限 2.5 KB）",
        "header": (
            "# 共享未证伪假设（硬上限 2.5 KB）\n\n"
            "> 当前主线共享的 3–8 条建模选择/未证伪假设，是 clean_room 范式反转的靶点。\n\n"
        ),
    },
    "ACTIVE_LEDGER": {
        "file": "ACTIVE_LEDGER.md",
        "cap": 4096,
        "visibility": "standard",
        "title": "活跃主线与端到端瓶颈（硬上限 4 KB）",
        "header": (
            "# 活跃主线与端到端瓶颈（硬上限 4 KB）\n\n"
            "> 同时记录“存在性/密度”和“构造求解成本”；仅有存在性而无可用求解器时标注 `[SOLVER-GAP]`。\n\n"
            "| 主线 | 存在性/目标 | 构造求解成本与瓶颈 | 负责角色 |\n"
            "| --- | --- | --- | --- |\n"
            "| （待录入） | （未测量） | （未测量） | - |\n\n"
        ),
    },
    "CAMPAIGN_SUMMARY": {
        "file": "CAMPAIGN_SUMMARY.md",
        "cap": 4096,
        "visibility": "standard",
        "title": "阶段里程碑与认证回执（硬上限 4 KB）",
        "header": (
            "# 阶段里程碑与认证回执（硬上限 4 KB）\n\n"
            "## 关键里程碑与最佳已验证复杂度\n\n"
            "## 回执与证据\n\n"
        ),
    },
    "ARCHIVE_LOG": {
        "file": "ARCHIVE_LOG.md",
        "cap": None,
        "visibility": "standard",
        "title": "冷归档日志（无上限，不自动注入）",
        "header": (
            "# 冷归档日志（无上限，不自动注入）\n\n"
            "> 从有上限活记忆中替换出来的详细历史；需要时用 `read_file` 或 CLI 查看。\n\n"
        ),
    },
}

VISIBILITY = {
    "standard": ("PRIMITIVES", "SYMBOLIC_CARDS", "GRAVEYARD", "ASSUMPTIONS",
                 "ACTIVE_LEDGER", "CAMPAIGN_SUMMARY"),
    "clean_room": ("PRIMITIVES", "GRAVEYARD", "ASSUMPTIONS"),
    "zero_import": ("PRIMITIVES",),
}

ALIASES = {
    "primitives": "PRIMITIVES",
    "symbolic_cards": "SYMBOLIC_CARDS",
    "symbolic-cards": "SYMBOLIC_CARDS",
    "cards": "SYMBOLIC_CARDS",
    "graveyard": "GRAVEYARD",
    "assumptions": "ASSUMPTIONS",
    "active_ledger": "ACTIVE_LEDGER",
    "active-ledger": "ACTIVE_LEDGER",
    "ledger": "ACTIVE_LEDGER",
    "campaign_summary": "CAMPAIGN_SUMMARY",
    "campaign-summary": "CAMPAIGN_SUMMARY",
    "summary": "CAMPAIGN_SUMMARY",
    "archive_log": "ARCHIVE_LOG",
    "archive-log": "ARCHIVE_LOG",
    "archive": "ARCHIVE_LOG",
}


class MemoryBudgetError(ValueError):
    """Raised when a write would exceed a capped living-memory file."""


def canonical_name(name: str) -> str:
    raw = str(name or "").strip()
    if raw in MEMORY_FILES:
        return raw
    low = raw.lower()
    if low in ALIASES:
        return ALIASES[low]
    if low.endswith(".md"):
        low = low[:-3]
        if low in ALIASES:
            return ALIASES[low]
        up = raw[:-3].upper()
        if up in MEMORY_FILES:
            return up
    raise ValueError(f"unknown living-memory file: {name} "
                     f"(choices: {', '.join(MEMORY_FILES)})")


def memory_dir() -> Path:
    raw = os.environ.get("SYMAGENT_MEMORY_DIR")
    path = Path(raw) if raw else DATA_DIR / "memory"
    return path


def path_for(name: str, root: Optional[Path] = None) -> Path:
    key = canonical_name(name)
    return (Path(root) if root else memory_dir()) / MEMORY_FILES[key]["file"]


def ensure(root: Optional[Path] = None, only: Optional[Iterable[str]] = None) -> Dict[str, Path]:
    base = Path(root) if root else memory_dir()
    base.mkdir(parents=True, exist_ok=True)
    created: Dict[str, Path] = {}
    keys = list(only) if only else list(MEMORY_FILES)
    for key in keys:
        key = canonical_name(key)
        target = base / MEMORY_FILES[key]["file"]
        if not target.exists():
            target.write_text(MEMORY_FILES[key]["header"] + "\n", encoding="utf-8")
        created[key] = target
    return created


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def read_file(name: str, root: Optional[Path] = None) -> str:
    ensure(root, only=[name])
    return path_for(name, root).read_text(encoding="utf-8")


def read_all(root: Optional[Path] = None, include_private: bool = True) -> Dict[str, str]:
    ensure(root)
    out: Dict[str, str] = {}
    for key, meta in MEMORY_FILES.items():
        if not include_private and key == "ARCHIVE_LOG":
            continue
        out[key] = path_for(key, root).read_text(encoding="utf-8")
    return out


def hashes(root: Optional[Path] = None) -> Dict[str, str]:
    ensure(root)
    out: Dict[str, str] = {}
    for key in MEMORY_FILES:
        text = path_for(key, root).read_text(encoding="utf-8")
        out[key] = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return out


def status(root: Optional[Path] = None) -> List[Dict[str, Any]]:
    ensure(root)
    rows: List[Dict[str, Any]] = []
    for key, meta in MEMORY_FILES.items():
        text = path_for(key, root).read_text(encoding="utf-8")
        used = _size(text)
        cap = meta["cap"]
        rows.append(
            {
                "name": key,
                "file": str(path_for(key, root)),
                "title": meta["title"],
                "visibility": meta["visibility"],
                "bytes": used,
                "cap": cap,
                "remaining": (cap - used) if cap is not None else None,
                "headroom_ratio": round(1 - used / cap, 3) if cap else None,
                "near_cap": bool(cap and (cap - used) < 256),
            }
        )
    return rows


def _check_budget(key: str, content: str) -> None:
    cap = MEMORY_FILES[key]["cap"]
    if cap is None:
        return
    size = _size(content)
    if size <= cap:
        return
    lines = content.splitlines()
    weights = sorted(
        ((_size(line), idx, line.strip()[:64]) for idx, line in enumerate(lines, 1) if line.strip()),
        key=lambda item: (-item[0], item[1]),
    )
    fattest = "; ".join(f"L{idx}({w}B): {txt!r}" for w, idx, txt in weights[:5])
    raise MemoryBudgetError(
        f"活记忆 {MEMORY_FILES[key]['file']} 超过硬上限：{size} B > {cap} B，"
        f"至少需要精简 {size - cap} B。最占空间的行：{fattest}。"
        f"请先归档被替代的条目（symagent living-memory --archive {key}），"
        f"详细历史写入无上限的 ARCHIVE_LOG.md。"
    )


def write_file(name: str, content: str, root: Optional[Path] = None) -> Dict[str, Any]:
    key = canonical_name(name)
    ensure(root, only=[key])
    content = str(content)
    if not content.endswith("\n"):
        content += "\n"
    _check_budget(key, content)
    path_for(key, root).write_text(content, encoding="utf-8")
    return {"name": key, "bytes": _size(content), "cap": MEMORY_FILES[key]["cap"]}


def _normalise_line(text: str) -> str:
    return " ".join(str(text or "").split()).lower()


def append(name: str, text: str, *, dedupe: bool = True, root: Optional[Path] = None) -> Dict[str, Any]:
    key = canonical_name(name)
    ensure(root, only=[key])
    path = path_for(key, root)
    content = path.read_text(encoding="utf-8")
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    if not lines:
        return {"name": key, "added": 0, "bytes": _size(content), "cap": MEMORY_FILES[key]["cap"]}
    existing = {_normalise_line(ln) for ln in content.splitlines()}
    added: List[str] = []
    for line in lines:
        if dedupe and _normalise_line(line) in existing:
            continue
        added.append(line)
        existing.add(_normalise_line(line))
    if not added:
        return {"name": key, "added": 0, "bytes": _size(content), "cap": MEMORY_FILES[key]["cap"]}
    new_content = content.rstrip("\n") + "\n" + "\n".join(added) + "\n"
    _check_budget(key, new_content)
    path.write_text(new_content, encoding="utf-8")
    return {"name": key, "added": len(added), "bytes": _size(new_content), "cap": MEMORY_FILES[key]["cap"]}


def archive(name: str, *, keep_markers: bool = True, root: Optional[Path] = None,
            matcher: Optional[str] = None) -> Dict[str, Any]:
    """Move body lines of a capped memory file into ARCHIVE_LOG and reset it."""
    key = canonical_name(name)
    if MEMORY_FILES[key]["cap"] is None:
        raise ValueError("ARCHIVE_LOG itself cannot be archived")
    ensure(root, only=[key, "ARCHIVE_LOG"])
    path = path_for(key, root)
    content = path.read_text(encoding="utf-8")
    keep: List[str] = []
    moved: List[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#") or stripped.startswith(">"):
            keep.append(line)
            continue
        if matcher and matcher not in line:
            keep.append(line)
            continue
        moved.append(line)
    today = dt.datetime.now().isoformat(timespec="seconds")
    archive_path = path_for("ARCHIVE_LOG", root)
    archive_text = archive_path.read_text(encoding="utf-8").rstrip("\n")
    if moved:
        archive_text += f"\n\n## [{today}] archived from {MEMORY_FILES[key]['file']}\n\n" + "\n".join(moved)
        archive_path.write_text(archive_text + "\n", encoding="utf-8")
    if matcher:
        new_content = "\n".join(keep).rstrip("\n") + "\n"
    elif key in ("SYMBOLIC_CARDS", "ACTIVE_LEDGER"):
        new_content = MEMORY_FILES[key]["header"]
    else:
        new_content = MEMORY_FILES[key]["header"]
    path.write_text(new_content, encoding="utf-8")
    return {"name": key, "moved": len(moved), "bytes": _size(new_content)}


def record_dead_end(approach: str, bound: str, *, cipher: str = "", source: str = "",
                    root: Optional[Path] = None) -> Dict[str, Any]:
    tag = f" (#{source})" if source else ""
    scope = f"{cipher}: " if cipher else ""
    line = f"- [{scope}{approach}] -> {bound}{tag}"
    return append("GRAVEYARD", line, root=root)


_CARD_SECTION_HEADINGS = {
    "K1": "## K1",
    "K2": "## K2",
    "K3": "## K3",
    "REVOKED": "## Revoked",
}


def _insert_under_section(content: str, heading_prefix: str, new_lines: List[str]) -> str:
    """Insert lines at the end of a Markdown ``##`` section, before the next ``##``."""
    lines = content.splitlines()
    start = None
    for idx, ln in enumerate(lines):
        if ln.strip().startswith(heading_prefix):
            start = idx
            break
    if start is None:
        return content.rstrip("\n") + "\n" + "\n".join(new_lines) + "\n"
    insert_at = len(lines)
    for idx in range(start + 1, len(lines)):
        if lines[idx].strip().startswith("## "):
            insert_at = idx
            break
    # Trim trailing blank lines inside the target section before inserting.
    tail = lines[insert_at:]
    while insert_at > start + 1 and not lines[insert_at - 1].strip():
        insert_at -= 1
    sep = [""] if (tail and tail[0].strip()) else []
    updated = lines[:insert_at] + new_lines + sep + tail
    return "\n".join(updated).rstrip("\n") + "\n"


def append_card(kind: str, title: str, rule: str, *, scope: str = "", status: str = "Candidate",
                evidence: str = "", depends_on: str = "", root: Optional[Path] = None) -> Dict[str, Any]:
    """Append a K1/K2/K3 card line into its proper section in SYMBOLIC_CARDS (bounded)."""
    k = str(kind or "K2").upper()
    if k not in ("K1", "K2", "K3"):
        raise ValueError("kind must be K1, K2 or K3")
    line = (
        f"- [{k}|{status}] {title}"
        f" | Scope: {scope or '-'} | Depends: {depends_on or 'none'}"
        f" | Evidence: {evidence or '-'} | Rule: {' '.join(str(rule).split())}"
    )
    ensure(root, only=["SYMBOLIC_CARDS"])
    path = path_for("SYMBOLIC_CARDS", root)
    content = path.read_text(encoding="utf-8")
    existing = {_normalise_line(ln) for ln in content.splitlines()}
    if _normalise_line(line) in existing:
        return {"name": "SYMBOLIC_CARDS", "added": 0, "bytes": _size(content),
                "cap": MEMORY_FILES["SYMBOLIC_CARDS"]["cap"]}
    section_key = "REVOKED" if str(status).lower().startswith("revoked") else k
    new_content = _insert_under_section(content, _CARD_SECTION_HEADINGS[section_key], [line])
    _check_budget("SYMBOLIC_CARDS", new_content)
    path.write_text(new_content, encoding="utf-8")
    return {"name": "SYMBOLIC_CARDS", "added": 1, "bytes": _size(new_content),
            "cap": MEMORY_FILES["SYMBOLIC_CARDS"]["cap"]}


def visible_files(isolation: str = "standard") -> List[str]:
    return list(VISIBILITY.get(str(isolation or "standard"), VISIBILITY["standard"]))


def injection_text(*, isolation: str = "standard", root: Optional[Path] = None,
                   max_chars: int = 7000) -> str:
    """Render the living memory block for a role prompt (visibility-filtered)."""
    ensure(root, only=visible_files(isolation))
    parts: List[str] = []
    for key in visible_files(isolation):
        text = read_file(key, root).strip()
        body = "\n".join(
            ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(">")
        )
        parts.append(f"### {key}\n{body}")
    out = "\n\n".join(parts)
    if len(out) > max_chars:
        out = out[: max_chars - 40].rstrip() + "\n…（活记忆已按预算截断）"
    return out


def _load_negative_results() -> List[Dict[str, Any]]:
    path = KB_DIR / "exploration" / "negative-results.yaml"
    if not path.exists():
        return []
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    items = doc.get("results") or []
    return [dict(x) for x in items if isinstance(x, dict)]


def sync_from_db(conn: sqlite3.Connection, *, root: Optional[Path] = None) -> Dict[str, Any]:
    """Distil active research memory / negative results into the living files.

    Idempotent: every synced line carries a stable ``(#src)`` marker so reruns
    only add new entries.  Existing manual lines are never removed.
    """
    ensure(root)
    summary: Dict[str, Any] = {
        "graveyard": 0, "cards_k3": 0, "assumptions": 0, "campaign": 0,
        "skipped_over_budget": [],
    }
    blocked: set = set()

    def _add(layer: str, text: str, key: str) -> int:
        if layer in blocked:
            return 0
        try:
            res = append(layer, text, root=root)
        except MemoryBudgetError:
            blocked.add(layer)
            summary["skipped_over_budget"].append(layer)
            return 0
        summary[key] += res["added"]
        return res["added"]

    def _contains(layer: str, marker: str) -> bool:
        try:
            return marker in read_file(layer, root)
        except Exception:
            return False

    # 1) GRAVEYARD from KB negative results + failed/partial lesson memories.
    for item in _load_negative_results():
        ident = str(item.get("id") or "").strip()
        if not ident:
            continue
        marker = f"(#neg:{ident})"
        if _contains("GRAVEYARD", marker):
            continue
        cipher = str(item.get("cipher") or "")
        approach = str(item.get("approach") or item.get("method") or "unknown")
        bound = str(item.get("bound") or item.get("why") or "失败/无收益")
        _add("GRAVEYARD", f"- [{cipher}: {approach[:90]}] -> {bound[:110]} {marker}", "graveyard")
    try:
        lesson_rows = query(
            conn,
            "SELECT * FROM research_memory WHERE kind='lesson' AND status='active' "
            "ORDER BY updated_at DESC LIMIT 8",
        )
    except sqlite3.OperationalError:
        lesson_rows = []
    for row in lesson_rows:
        item = dict(row)
        src = f"mem-{item['kind']}-{item['source_kind']}-{item['source_id']}-{item['id']}"
        marker = f"(#src:{src})"
        if _contains("GRAVEYARD", marker):
            continue
        scope = "/".join(x for x in (item.get("cipher_slug"), item.get("method")) if x) or "general"
        title = " ".join(str(item.get("title") or "").split())[:90]
        _add("GRAVEYARD", f"- [{scope}: {title[:70]}] -> 失败/截断，先读事件 {marker}", "graveyard")

    # 2) SYMBOLIC_CARDS K3 from verified result memories (deduped by scope + title).
    try:
        result_rows = query(
            conn,
            "SELECT * FROM research_memory WHERE kind='result' AND status='active' "
            "ORDER BY confidence DESC, updated_at DESC LIMIT 25",
        )
    except sqlite3.OperationalError:
        result_rows = []
    seen_k3_keys: set = set()
    existing_cards_text = read_file("SYMBOLIC_CARDS", root)
    for row in result_rows:
        item = dict(row)
        marker = f"(#src:mem-result-{item['id']})"
        scope = "/".join(x for x in (item.get("cipher_slug"), item.get("method")) if x) or "general"
        title = " ".join(str(item.get("title") or "").split())[:90]
        dedupe_key = (scope.lower(), title.lower())
        if marker in existing_cards_text or dedupe_key in seen_k3_keys or title in existing_cards_text:
            seen_k3_keys.add(dedupe_key)
            continue
        seen_k3_keys.add(dedupe_key)
        if "SYMBOLIC_CARDS" in blocked:
            break
        try:
            res = append_card(
                "K3",
                title,
                "可直接检索复用，结论边界见实验报告",
                scope=scope,
                status="Verified",
                evidence=f"experiment #{item.get('source_id')} {marker}",
                root=root,
            )
            summary["cards_k3"] += res["added"]
            existing_cards_text = read_file("SYMBOLIC_CARDS", root)
        except MemoryBudgetError:
            blocked.add("SYMBOLIC_CARDS")
            summary["skipped_over_budget"].append("SYMBOLIC_CARDS")
            break

    # 3) ASSUMPTIONS from exploration hypotheses.
    hyp_path = KB_DIR / "exploration" / "hypotheses.yaml"
    if hyp_path.exists():
        try:
            doc = yaml.safe_load(hyp_path.read_text(encoding="utf-8")) or {}
        except Exception:
            doc = {}
        for h in (doc.get("hypotheses") or [])[:4]:
            if not isinstance(h, dict):
                continue
            hid = str(h.get("id") or h.get("key") or h.get("title") or "")[:40]
            marker = f"(#hyp:{hid})"
            if not hid or _contains("ASSUMPTIONS", marker):
                continue
            title = " ".join(str(h.get("title") or "").split())[:80]
            target = str(h.get("target") or "-")
            falsify = " ".join(str(h.get("falsify") or h.get("next_step") or "先做最小可证伪实验").split())[:90]
            _add("ASSUMPTIONS", f"- {title}（目标 {target}）；证伪条件：{falsify} {marker}", "assumptions")
            if "ASSUMPTIONS" in blocked:
                break

    # 4) CAMPAIGN_SUMMARY milestone snapshot (dedupe on UTC date + counts).
    try:
        n_exp = query(conn, "SELECT COUNT(*) AS n FROM experiments")[0]["n"]
        n_ev = query(conn, "SELECT COUNT(*) AS n FROM evidence")[0]["n"]
        n_mem = query(conn, "SELECT COUNT(*) AS n FROM research_memory WHERE status='active'")[0]["n"]
    except sqlite3.OperationalError:
        n_exp = n_ev = n_mem = 0
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    marker = f"(#snapshot:{today}:{n_exp}:{n_ev})"
    if not _contains("CAMPAIGN_SUMMARY", marker):
        _add(
            "CAMPAIGN_SUMMARY",
            f"- [里程碑 {today}] 实验 {n_exp} 个，证据 {n_ev} 条，活跃记忆 {n_mem} 条 {marker}",
            "campaign",
        )
    return summary


def markdown(root: Optional[Path] = None) -> str:
    lines = ["# 活记忆状态（有界共享记忆）", ""]
    for item in status(root):
        cap = item["cap"]
        cap_txt = f"{item['bytes']}/{cap} B（剩余 {item['remaining']} B）" if cap else f"{item['bytes']} B（无上限）"
        flag = " ⚠️ 接近上限，先归档再写入" if item["near_cap"] else ""
        lines.append(f"- **{item['name']}** `{item['file']}`：{cap_txt}；可见范围={item['visibility']}{flag}")
    lines.append("")
    for key in ("PRIMITIVES", "GRAVEYARD", "ASSUMPTIONS", "SYMBOLIC_CARDS"):
        lines.append(f"## {key}")
        lines.append("")
        lines.append(read_file(key, root).strip())
        lines.append("")
    return "\n".join(lines)
