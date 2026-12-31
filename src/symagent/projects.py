"""Persistent Research Projects Workspace & Complete Thesis/Paper Bundle Exporter (Wave-31).

Allows researchers to organize multi-session symmetric cryptanalysis studies into named
persistent projects (`research_projects` + `research_project_items` in SQLite):
  - Attach AI Director runs, prior-art feasibility checks, anti-scoop watchlist entries,
    target ciphers, KB papers, experiments, and free-form Markdown research notes;
  - Track an automated 5-stage research readiness checklist (`0-100%`) with concrete next actions;
  - Export a single self-contained, SHA-256-verified `.zip` delivery bundle combining
    project notes, auto-generated related work (`related_work.md` + `.tex` + `.bib`),
    and every attached Director run's Overleaf LaTeX draft + standalone offline `reproduce.py`.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sqlite3
import zipfile
from typing import Any, Dict, List, Optional

from . import director, lit_review, paper_drafter
from .db import jdump, jload, query, query_one, utcnow

VALID_STATUSES = ("active", "drafting", "submitted", "archived")
VALID_ITEM_KINDS = ("director_run", "prior_art", "watchlist", "cipher", "paper", "experiment", "note")


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS research_projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            target_ciphers_json TEXT DEFAULT '[]',
            tags_json TEXT DEFAULT '[]',
            notes_md TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS research_project_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            item_ref TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT DEFAULT '',
            meta_json TEXT DEFAULT '{}',
            created_at TEXT NOT NULL,
            UNIQUE(project_id, kind, item_ref)
        );
        CREATE INDEX IF NOT EXISTS idx_proj_items_pid ON research_project_items(project_id, created_at DESC);
        """
    )
    conn.commit()


def _slugify(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (title or "").lower()).strip("-")
    if not s:
        s = "project"
    return s[:48]


def _norm_ciphers(ciphers: Optional[Any]) -> List[str]:
    if not ciphers:
        return []
    if isinstance(ciphers, str):
        raw = [x.strip().lower() for x in re.split(r"[,;\s]+", ciphers) if x.strip()]
    else:
        raw = [str(x).strip().lower() for x in ciphers if str(x).strip()]
    out: List[str] = []
    for x in raw:
        if x not in out:
            out.append(x)
    return out


def _compute_readiness(project: Dict[str, Any], items: List[Dict[str, Any]]) -> Dict[str, Any]:
    kinds = {it["kind"] for it in items}
    has_ciphers = bool(project.get("target_ciphers")) or ("cipher" in kinds)
    has_prior_art = ("prior_art" in kinds) or ("director_run" in kinds)
    has_watchlist = "watchlist" in kinds
    has_director = "director_run" in kinds
    has_notes_or_papers = bool((project.get("notes_md") or "").strip()) or ("paper" in kinds) or ("note" in kinds)

    checks = [
        {
            "key": "target_ciphers",
            "label": "明确目标算法与相关工作综述范围",
            "done": has_ciphers,
            "action_hint": "添加目标算法即可一键生成相关工作综述与 LaTeX 对比表",
        },
        {
            "key": "prior_art",
            "label": "立项前自主查重与科研价值评估",
            "done": has_prior_art,
            "action_hint": "前往 /research-gate 或启动 AI 科研团队自动完成立项查重",
        },
        {
            "key": "watchlist",
            "label": "加入课题防撞车监控列表（Watchlist）",
            "done": has_watchlist,
            "action_hint": "定期巡检 5 源在线文献防止研究期间撞车",
        },
        {
            "key": "director_run",
            "label": "AI 首席研究员并行求解与洁净室核查",
            "done": has_director,
            "action_hint": "一键启动 AI 团队求解并自动归档至本项目",
        },
        {
            "key": "notes_or_papers",
            "label": "沉淀研究笔记 / 核心文献与论文草稿",
            "done": has_notes_or_papers,
            "action_hint": "在项目工作台记录关键结论或一键导出 Overleaf 项目包",
        },
    ]
    done_cnt = sum(1 for c in checks if c["done"])
    pct = round(done_cnt * 100.0 / len(checks), 1)
    next_step = next((c["action_hint"] for c in checks if not c["done"]), "五阶段已全部就绪，可直接一键导出完整论文/课题交付包 (.zip)！")
    return {
        "done_count": done_cnt,
        "total_count": len(checks),
        "readiness_pct": pct,
        "checks": checks,
        "next_action": next_step,
    }


def _hydrate_project(conn: sqlite3.Connection, row: sqlite3.Row, *, with_items: bool = True) -> Dict[str, Any]:
    d = dict(row)
    d["target_ciphers"] = jload(d.pop("target_ciphers_json", "[]"), [])
    d["tags"] = jload(d.pop("tags_json", "[]"), [])
    items: List[Dict[str, Any]] = []
    if with_items:
        for r in query(
            conn,
            "SELECT * FROM research_project_items WHERE project_id=? ORDER BY created_at DESC, id DESC",
            (d["id"],),
        ):
            it = dict(r)
            it["meta"] = jload(it.pop("meta_json", "{}"), {})
            items.append(it)
    else:
        for r in query(conn, "SELECT kind FROM research_project_items WHERE project_id=?", (d["id"],)):
            items.append({"kind": r["kind"]})
    d["items"] = items if with_items else []
    d["item_count"] = len(items)
    d["readiness"] = _compute_readiness(d, items)
    return d


def create_project(
    conn: sqlite3.Connection,
    title: str,
    *,
    description: str = "",
    target_ciphers: Optional[Any] = None,
    tags: Optional[List[str]] = None,
    notes_md: str = "",
    status: str = "active",
) -> Dict[str, Any]:
    ensure_tables(conn)
    clean_title = (title or "").strip()
    if not clean_title:
        return {"ok": False, "error": "project title is required"}
    st = status if status in VALID_STATUSES else "active"
    base_slug = _slugify(clean_title)
    slug = base_slug
    idx = 2
    while query_one(conn, "SELECT 1 FROM research_projects WHERE slug=?", (slug,)):
        slug = f"{base_slug}-{idx}"
        idx += 1
    c_list = _norm_ciphers(target_ciphers)
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO research_projects (slug, title, description, status, target_ciphers_json, tags_json, notes_md, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (slug, clean_title, (description or "").strip(), st, jdump(c_list), jdump(tags or []), notes_md or "", now, now),
    )
    pid = int(cur.lastrowid)
    # Also attach initial target ciphers as project items for unified navigation
    for cs in c_list:
        conn.execute(
            "INSERT OR IGNORE INTO research_project_items (project_id, kind, item_ref, title, url, meta_json, created_at) "
            "VALUES (?, 'cipher', ?, ?, ?, '{}', ?)",
            (pid, cs, cs.upper(), f"/ciphers/{cs}", now),
        )
    conn.commit()
    proj = get_project(conn, pid)
    return {"ok": True, "project": proj}


def list_projects(conn: sqlite3.Connection, *, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    ensure_tables(conn)
    if status and status in VALID_STATUSES:
        rows = query(
            conn,
            "SELECT * FROM research_projects WHERE status=? ORDER BY updated_at DESC, id DESC LIMIT ?",
            (status, max(1, min(200, int(limit)))),
        )
    else:
        rows = query(
            conn,
            "SELECT * FROM research_projects ORDER BY updated_at DESC, id DESC LIMIT ?",
            (max(1, min(200, int(limit))),),
        )
    return [_hydrate_project(conn, r, with_items=False) for r in rows]


def get_project(conn: sqlite3.Connection, project_id_or_slug: Any) -> Optional[Dict[str, Any]]:
    ensure_tables(conn)
    raw = str(project_id_or_slug or "").strip()
    if raw.isdigit():
        row = query_one(conn, "SELECT * FROM research_projects WHERE id=?", (int(raw),))
    else:
        row = query_one(conn, "SELECT * FROM research_projects WHERE slug=?", (raw,))
    if not row:
        return None
    return _hydrate_project(conn, row, with_items=True)


def update_project(
    conn: sqlite3.Connection,
    project_id: int,
    *,
    title: Optional[str] = None,
    description: Optional[str] = None,
    status: Optional[str] = None,
    target_ciphers: Optional[Any] = None,
    notes_md: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_tables(conn)
    row = query_one(conn, "SELECT * FROM research_projects WHERE id=?", (int(project_id),))
    if not row:
        return {"ok": False, "error": f"project #{project_id} not found"}
    new_title = (title.strip() if title is not None and title.strip() else row["title"])
    new_desc = (description.strip() if description is not None else row["description"])
    new_status = (status if status in VALID_STATUSES else row["status"]) if status is not None else row["status"]
    new_ciphers = jdump(_norm_ciphers(target_ciphers)) if target_ciphers is not None else row["target_ciphers_json"]
    new_notes = notes_md if notes_md is not None else row["notes_md"]
    now = utcnow()
    conn.execute(
        "UPDATE research_projects SET title=?, description=?, status=?, target_ciphers_json=?, notes_md=?, updated_at=? WHERE id=?",
        (new_title, new_desc, new_status, new_ciphers, new_notes, now, int(project_id)),
    )
    conn.commit()
    return {"ok": True, "project": get_project(conn, int(project_id))}


def delete_project(conn: sqlite3.Connection, project_id: int) -> Dict[str, Any]:
    ensure_tables(conn)
    conn.execute("DELETE FROM research_project_items WHERE project_id=?", (int(project_id),))
    cur = conn.execute("DELETE FROM research_projects WHERE id=?", (int(project_id),))
    conn.commit()
    return {"ok": cur.rowcount > 0, "deleted_id": int(project_id)}


def attach_item(
    conn: sqlite3.Connection,
    project_id: int,
    *,
    kind: str,
    item_ref: str,
    title: str = "",
    url: str = "",
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    ensure_tables(conn)
    proj = query_one(conn, "SELECT * FROM research_projects WHERE id=?", (int(project_id),))
    if not proj:
        return {"ok": False, "error": f"project #{project_id} not found"}
    k = (kind or "").strip().lower()
    if k not in VALID_ITEM_KINDS:
        return {"ok": False, "error": f"invalid item kind: {k}; expected one of {VALID_ITEM_KINDS}"}
    ref = str(item_ref or "").strip()
    if not ref:
        return {"ok": False, "error": "item_ref is required"}

    # Auto-infer helpful default title & URL when omitted
    auto_title = (title or "").strip()
    auto_url = (url or "").strip()
    if k == "cipher":
        if not auto_url:
            auto_url = f"/ciphers/{ref.lower()}"
        if not auto_title:
            auto_title = ref.upper()
        # Keep target_ciphers synced
        cur_c = jload(proj["target_ciphers_json"], [])
        if ref.lower() not in cur_c:
            cur_c.append(ref.lower())
            conn.execute(
                "UPDATE research_projects SET target_ciphers_json=?, updated_at=? WHERE id=?",
                (jdump(cur_c), utcnow(), int(project_id)),
            )
    elif k == "director_run":
        if not auto_url:
            auto_url = f"/director#run-{ref}"
        if not auto_title:
            auto_title = f"AI 团队研究 #{ref}"
    elif k == "watchlist":
        if not auto_url:
            auto_url = "/research-gate#watchlist-section"
        if not auto_title:
            auto_title = f"防撞车监控 #{ref}"
    elif k == "prior_art":
        if not auto_url:
            auto_url = "/research-gate"
        if not auto_title:
            auto_title = f"立项查重记录 #{ref}"
    elif k == "paper":
        if not auto_url:
            auto_url = f"/literature?q={ref}"
        if not auto_title:
            auto_title = ref
    elif not auto_title:
        auto_title = ref

    now = utcnow()
    conn.execute(
        "INSERT OR REPLACE INTO research_project_items (project_id, kind, item_ref, title, url, meta_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (int(project_id), k, ref, auto_title, auto_url, jdump(meta or {}), now),
    )
    conn.execute("UPDATE research_projects SET updated_at=? WHERE id=?", (now, int(project_id)))
    conn.commit()
    return {"ok": True, "project": get_project(conn, int(project_id))}


def detach_item(conn: sqlite3.Connection, project_id: int, item_id: int) -> Dict[str, Any]:
    ensure_tables(conn)
    cur = conn.execute(
        "DELETE FROM research_project_items WHERE project_id=? AND id=?",
        (int(project_id), int(item_id)),
    )
    conn.execute("UPDATE research_projects SET updated_at=? WHERE id=?", (utcnow(), int(project_id)))
    conn.commit()
    return {"ok": cur.rowcount > 0, "project": get_project(conn, int(project_id))}


def export_project_bundle_zip(
    conn: sqlite3.Connection,
    project_id: int,
    *,
    paper_style: str = "zh_thesis",
) -> bytes:
    """Build a complete, SHA-256-verified `.zip` delivery package for a research project."""
    proj = get_project(conn, int(project_id))
    if not proj:
        raise KeyError(f"project #{project_id} not found")

    files: Dict[str, bytes] = {}

    # 1. PROJECT_README.md
    rd = proj["readiness"]
    readme_lines = [
        f"# 科研课题交付包：{proj['title']}",
        "",
        f"- 项目编号：`#{proj['id']}` (`{proj['slug']}`)",
        f"- 状态：`{proj['status']}`｜就绪度：**{rd['readiness_pct']}%** ({rd['done_count']}/{rd['total_count']})",
        f"- 目标算法：`{', '.join(proj['target_ciphers']) or '未指定'}`",
        f"- 导出时间：`{utcnow()}`",
        "",
        "## 课题简介",
        proj.get("description") or "（暂无简介）",
        "",
        "## 5 阶段科研就绪清单",
    ]
    for chk in rd["checks"]:
        readme_lines.append(f"- [{'x' if chk['done'] else ' '}] **{chk['label']}**")
    readme_lines.extend(["", "## 已关联研究产物"])
    for it in proj["items"]:
        readme_lines.append(f"- `{it['kind']}` · **{it['title']}** (`{it['item_ref']}`)")
    if not proj["items"]:
        readme_lines.append("- （暂无关联条目）")
    readme_lines.extend(["", "## 研究笔记", proj.get("notes_md") or "（暂无研究笔记）", ""])
    files["PROJECT_README.md"] = "\n".join(readme_lines).encode("utf-8")

    # 2. Auto-generated Related Work Survey + LaTeX Table + 1-to-1 BibTeX
    if proj["target_ciphers"] or proj["title"]:
        lr = lit_review.generate_literature_review(
            conn,
            ciphers=proj["target_ciphers"] or None,
            query_text=proj["title"] if not proj["target_ciphers"] else None,
            limit_papers=35,
        )
        files["related_work/related_work.md"] = lr["markdown"].encode("utf-8")
        files["related_work/related_work.tex"] = lr["latex_section"].encode("utf-8")
        files["related_work/related_work.bib"] = lr["bibtex"].encode("utf-8")

    # 3. Attached Director runs -> full Overleaf LaTeX + BibTeX + offline reproduce.py + report.md
    for it in proj["items"]:
        if it["kind"] == "director_run" and str(it["item_ref"]).isdigit():
            rid = int(it["item_ref"])
            try:
                run = director.get_director_run(conn, rid)
                if not run:
                    continue
                prefix = f"director_run_{rid}"
                files[f"{prefix}/report.md"] = (run.get("final_report_md") or "").encode("utf-8")
                files[f"{prefix}/reproduce.py"] = paper_drafter.generate_reproduce_script(run).encode("utf-8")
                draft = paper_drafter.draft_paper_from_director_run(conn, rid, style=paper_style)
                if draft.get("ok"):
                    files[f"{prefix}/overleaf/main.tex"] = draft["tex"].encode("utf-8")
                    files[f"{prefix}/overleaf/references.bib"] = draft["bib"].encode("utf-8")
            except Exception:
                continue

    # 4. SHA-256 Integrity Manifest
    manifest = {
        "project_id": proj["id"],
        "project_slug": proj["slug"],
        "exported_at": utcnow(),
        "files": {
            name: {
                "bytes": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
            }
            for name, blob in sorted(files.items())
        },
    }
    files["MANIFEST_SHA256.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, blob in sorted(files.items()):
            zf.writestr(name, blob)
    return buf.getvalue()
