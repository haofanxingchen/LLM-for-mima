"""Agent procedural skills stored as SKILL.md packages.

Inspired by CipherLab's role playbooks and OpenViking's SKILL.md package model:
YAML frontmatter (name, description, roles, allowed-tools, tags), Markdown body,
and an integrity manifest (per-file SHA-256 + package revision).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .config import KB_DIR

SKILLS_DIR = KB_DIR / "skills"
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_MAX_ENTRIES = 512
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024


def _skills_root(root: Optional[Path | str]) -> Path:
    return Path(root) if root else SKILLS_DIR


def parse_skill_text(text: str) -> tuple[Dict[str, Any], str]:
    raw = text or ""
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            try:
                meta = yaml.safe_load(parts[1]) or {}
            except Exception as exc:
                raise ValueError(f"invalid SKILL.md frontmatter YAML: {exc}") from exc
            if not isinstance(meta, dict):
                raise ValueError("SKILL.md frontmatter must be a mapping")
            return meta, parts[2].lstrip("\n")
    return {}, raw


def _allowed_tools(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in re.split(r"[,\s]+", value) if part]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return []


def _roles(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.replace(",", " ").split() if x.strip()]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return []


def validate_skill_text(text: str, *, strict: bool = False) -> Dict[str, Any]:
    errors: List[Dict[str, str]] = []
    warnings: List[Dict[str, str]] = []
    try:
        meta, body = parse_skill_text(text)
    except ValueError as exc:
        return {"valid": False, "strict": bool(strict), "errors": [{"rule": "frontmatter", "message": str(exc)}],
                "warnings": []}
    name = str(meta.get("name") or "").strip()
    desc = str(meta.get("description") or "").strip()
    if not name:
        errors.append({"rule": "name_required", "field": "name", "message": "name is required"})
    elif not _NAME_RE.fullmatch(name):
        errors.append({"rule": "name_format", "field": "name",
                       "message": "name must match [a-z0-9][a-z0-9_-]{1,63}"})
    if not desc:
        errors.append({"rule": "description_required", "field": "description",
                       "message": "description is required"})
    elif len(desc) > 1024:
        errors.append({"rule": "description_too_long", "field": "description",
                       "message": "description must be <= 1024 characters"})
    body_lines = len(body.splitlines())
    if body_lines > 500:
        message = "SKILL.md body exceeds 500 lines"
        (errors if strict else warnings).append({"rule": "body_too_long", "message": message})
    allowed = _allowed_tools(meta.get("allowed-tools") or meta.get("allowed_tools"))
    return {
        "valid": not errors,
        "strict": bool(strict),
        "name": name,
        "description": desc,
        "roles": _roles(meta.get("roles")),
        "allowed_tools": allowed,
        "tags": list(meta.get("tags") or []) if isinstance(meta.get("tags"), list) else [],
        "body_lines": body_lines,
        "errors": errors,
        "warnings": warnings,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def integrity_manifest(skill_dir: Path) -> Dict[str, Any]:
    files = []
    total = 0
    entries = 0
    for path in sorted(skill_dir.rglob("*")):
        entries += 1
        if entries > _MAX_ENTRIES:
            raise ValueError("skill package exceeds 512 entries")
        if path.name == ".source.json" or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(skill_dir).as_posix()
        if path.is_dir():
            files.append({"path": rel, "is_dir": True, "kind": "directory"})
            continue
        data = path.read_bytes()
        if len(data) > _MAX_FILE_BYTES:
            raise ValueError(f"skill file exceeds 16 MiB: {rel}")
        total += len(data)
        if total > _MAX_TOTAL_BYTES:
            raise ValueError("skill package exceeds 64 MiB total")
        files.append({
            "path": rel, "is_dir": False, "size": len(data),
            "sha256": _sha256_bytes(data),
            "kind": "definition" if rel == "SKILL.md" else "auxiliary",
        })
    digest = hashlib.sha256()
    for item in files:
        digest.update(item["path"].encode("utf-8"))
        digest.update(b"\0" + str(item.get("is_dir", False)).encode() + b"\0")
        digest.update(str(item.get("size", 0)).encode() + b"\0")
        digest.update(str(item.get("sha256", "")).encode() + b"\0")
    return {
        "revision": digest.hexdigest()[:32],
        "files": files,
        "file_count": sum(1 for f in files if not f["is_dir"]),
        "total_bytes": total,
    }


def list_skills(*, role: Optional[str] = None, root: Optional[Path | str] = None) -> List[Dict[str, Any]]:
    base = _skills_root(root)
    if not base.exists():
        return []
    out = []
    for path in sorted(base.glob("*/SKILL.md")):
        try:
            text = path.read_text(encoding="utf-8")
            check = validate_skill_text(text)
            if not check["valid"]:
                continue
            meta, body = parse_skill_text(text)
            roles = check["roles"]
            if role and roles and role not in roles:
                continue
            manifest = integrity_manifest(path.parent)
            out.append({
                "name": check["name"],
                "description": check["description"],
                "roles": roles,
                "allowed_tools": check["allowed_tools"],
                "tags": check["tags"],
                "abstract": check["description"][:256],
                "revision": manifest["revision"],
                "content_sha256": _sha256_bytes(text.encode("utf-8")),
                "path": str(path),
            })
        except Exception:
            continue
    return out


def get_skill(name: str, *, role: Optional[str] = None,
              root: Optional[Path | str] = None) -> Optional[Dict[str, Any]]:
    base = _skills_root(root)
    path = base / str(name) / "SKILL.md"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    check = validate_skill_text(text, strict=True)
    if not check["valid"]:
        return None
    meta, body = parse_skill_text(text)
    manifest = integrity_manifest(path.parent)
    allowed = check["allowed_tools"]
    roles = check["roles"]
    return {
        "name": check["name"],
        "description": check["description"],
        "roles": roles,
        "allowed_tools": allowed,
        "tags": check["tags"],
        "abstract": check["description"][:256],
        "overview": "\n".join(body.strip().splitlines()[:12]),
        "content": body,
        "raw": text,
        "revision": manifest["revision"],
        "content_sha256": _sha256_bytes(text.encode("utf-8")),
        "files": manifest["files"],
        "role_allowed": (not role) or (not roles) or role in roles,
        "allowed_tools_supported": True,
    }


def find_skills(query: str, *, role: Optional[str] = None, limit: int = 10,
                root: Optional[Path | str] = None) -> List[Dict[str, Any]]:
    terms = [t.lower() for t in (query or "").split() if t.strip()]
    scored = []
    for item in list_skills(role=role, root=root):
        skill = get_skill(item["name"], root=root) or {}
        haystack = " ".join([
            item.get("name", ""), item.get("description", ""),
            " ".join(item.get("tags", [])), skill.get("content", ""),
        ]).lower()
        score = sum(haystack.count(t) * (3 if t in item["name"].lower() else 1) for t in terms)
        if terms and score <= 0:
            continue
        scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
    return [item for _, item in scored[: max(1, int(limit))]]
