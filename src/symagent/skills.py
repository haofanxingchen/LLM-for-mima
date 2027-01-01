"""Markdown skill packs for agent roles (adapted from CipherLab's 6 skills).

Skills are small, auditable Markdown files with YAML frontmatter stored in
``kb/skills/<name>/SKILL.md`` (override the directory with
``SYMAGENT_SKILLS_DIR``).  Role prompts inject only the skills bound to that
role, and the ``load_skill`` agent tool lets a model pull a full skill on
demand without stuffing every playbook into the system prompt.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .config import KB_DIR

_FRONTMATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n?", re.S)


def skills_dir() -> Path:
    raw = os.environ.get("SYMAGENT_SKILLS_DIR")
    return Path(raw) if raw else KB_DIR / "skills"


def _parse(text: str) -> tuple:
    meta: Dict[str, Any] = {}
    body = text
    match = _FRONTMATTER.match(text)
    if match:
        try:
            meta = yaml.safe_load(match.group(1)) or {}
        except yaml.YAMLError:
            meta = {}
        body = text[match.end():]
    if not isinstance(meta, dict):
        meta = {}
    return meta, body.strip()


def _load_path(path: Path) -> Dict[str, Any]:
    meta, body = _parse(path.read_text(encoding="utf-8"))
    name = str(meta.get("name") or path.parent.name).strip()
    roles = meta.get("roles") or []
    if isinstance(roles, str):
        roles = [r.strip() for r in roles.split(",") if r.strip()]
    tags = meta.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    return {
        "name": name,
        "description": str(meta.get("description") or "").strip(),
        "roles": [str(r) for r in roles],
        "tags": [str(t) for t in tags],
        "path": str(path),
        "content": body,
    }


_SKILLS_CACHE: Dict[str, Tuple[Tuple[int, int], float, List[Dict[str, Any]]]] = {}
_SKILLS_CACHE_TTL = 30.0


def list_skills() -> List[Dict[str, Any]]:
    root = skills_dir()
    if not root.exists():
        return []
    cache_key = str(root.resolve())
    try:
        st_dir = root.stat()
        entries = sorted(root.glob("*/SKILL.md"))
        sig = (len(entries), int(st_dir.st_mtime_ns))
    except OSError:
        entries = sorted(root.glob("*/SKILL.md"))
        sig = (len(entries), 0)
    now = time.monotonic()
    cached = _SKILLS_CACHE.get(cache_key)
    if cached and cached[0] == sig and (now - cached[1]) < _SKILLS_CACHE_TTL:
        return [dict(s) for s in cached[2]]
    items: List[Dict[str, Any]] = []
    seen: set = set()
    for path in entries:
        try:
            skill = _load_path(path)
        except OSError:
            continue
        if skill["name"] in seen:
            continue
        seen.add(skill["name"])
        items.append(skill)
    _SKILLS_CACHE[cache_key] = (sig, now, items)
    return [dict(s) for s in items]


def get_skill(name: str) -> Optional[Dict[str, Any]]:
    key = str(name or "").strip().lower()
    if not key:
        return None
    for skill in list_skills():
        if skill["name"].lower() == key:
            return skill
    # Allow fuzzy match on directory name / prefix.
    for skill in list_skills():
        if Path(skill["path"]).parent.name.lower() == key or key in skill["name"].lower():
            return skill
    return None


def is_paper_skill(skill: Dict[str, Any]) -> bool:
    name = str(skill.get("name") or "").lower()
    tags = [str(t).lower() for t in (skill.get("tags") or [])]
    return name.startswith("paper-") or "paper-reproduction" in tags


def for_role(role: str, include_papers: bool = False) -> List[Dict[str, Any]]:
    key = str(role or "").strip().lower()
    if not key:
        return []
    out = []
    for skill in list_skills():
        if not include_papers and is_paper_skill(skill):
            continue
        roles = [r.lower() for r in skill["roles"]]
        if key in roles or "all" in roles:
            out.append(skill)
    return out


def search_skills(query_text: str, *, tag: Optional[str] = None,
                  include_papers: bool = True, limit: int = 12) -> List[Dict[str, Any]]:
    """Search skill packs (including 100+ paper reproduction playbooks) by keyword/tag."""
    tokens = [t.strip().lower() for t in re.split(r"[\s,/]+", str(query_text or "")) if t.strip()]
    tag_low = str(tag or "").strip().lower()
    scored: List[tuple] = []
    for skill in list_skills():
        if not include_papers and is_paper_skill(skill):
            continue
        tags_low = [str(t).lower() for t in (skill.get("tags") or [])]
        if tag_low and not any(tag_low in t for t in tags_low):
            continue
        name_low = skill["name"].lower()
        desc_low = skill["description"].lower()
        body_low = skill["content"][:2000].lower()
        score = 0
        if not tokens:
            score = 1
        else:
            for tok in tokens:
                if tok in name_low:
                    score += 6
                if any(tok in t for t in tags_low):
                    score += 4
                if tok in desc_low:
                    score += 3
                if tok in body_low:
                    score += 1
        if score > 0:
            scored.append((score, skill["name"], skill))
    scored.sort(key=lambda item: (-item[0], item[1]))
    out = []
    for score, _, skill in scored[: max(1, int(limit))]:
        out.append({
            "name": skill["name"],
            "description": skill["description"],
            "tags": skill["tags"],
            "roles": skill["roles"],
            "is_paper": is_paper_skill(skill),
            "score": score,
        })
    return out


def prompt_block(role: Optional[str] = None, extra: Optional[List[str]] = None,
                 max_chars: int = 4500) -> str:
    selected: List[Dict[str, Any]] = []
    names: List[str] = []
    if role:
        for skill in for_role(role):
            if skill["name"] not in names:
                selected.append(skill)
                names.append(skill["name"])
    for name in extra or []:
        skill = get_skill(name)
        if skill and skill["name"] not in names:
            selected.append(skill)
            names.append(skill["name"])
    if not selected:
        return ""
    parts = ["## 已加载技能（Skill 摘要；需要时调用 load_skill 读取全文）"]
    for skill in selected:
        excerpt = skill["content"]
        # Keep the first heading lines + bullet points compact.
        lines = [ln for ln in excerpt.splitlines() if ln.strip()]
        digest = "\n".join(lines[:14])
        if len(digest) > 900:
            digest = digest[:900].rstrip() + "…"
        parts.append(f"### {skill['name']}\n{skill['description']}\n{digest}")
    text = "\n\n".join(parts)
    if len(text) > max_chars:
        text = text[: max_chars - 30].rstrip() + "\n…（技能摘要已截断）"
    return text


def markdown_list() -> str:
    rows = list_skills()
    lines = ["# 技能库（Skills）", ""]
    if not rows:
        lines.append("暂无技能；在 `kb/skills/<name>/SKILL.md` 中添加。")
        return "\n".join(lines)
    for skill in rows:
        roles = ", ".join(skill["roles"]) or "-"
        lines.append(f"- **{skill['name']}**（角色：{roles}）— {skill['description']}")
    return "\n".join(lines)
