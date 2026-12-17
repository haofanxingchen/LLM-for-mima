"""Bounded live memory files for long-running agent campaigns.

Modelled on the clean-room / knowledge-steward idea: a small set of hard
byte-budget Markdown files, injected incrementally into agent context, with
visibility rules for clean-room and zero-import roles.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import WORKSPACE_DIR

BUDGETS: Dict[str, Optional[int]] = {
    "PRIMITIVES.md": 4096,
    "SYMBOLIC_CARDS.md": 8192,
    "GRAVEYARD.md": 3072,
    "ASSUMPTIONS.md": 2560,
    "ACTIVE_LEDGER.md": 4096,
    "CAMPAIGN_SUMMARY.md": 4096,
    "ARCHIVE_LOG.md": None,
}

HEADERS: Dict[str, str] = {
    "PRIMITIVES.md": "# PRIMITIVES (textbook-only, clean-room readable)\n\n",
    "SYMBOLIC_CARDS.md": "# SYMBOLIC CARDS (K1/K2/K3)\n\n",
    "GRAVEYARD.md": "# GRAVEYARD (falsified paths: method + explicit assumption -> observed lower bound)\n\n",
    "ASSUMPTIONS.md": "# ASSUMPTIONS (active shared mainline hypotheses)\n\n",
    "ACTIVE_LEDGER.md": "# ACTIVE LEDGER (existence vs construction bottlenecks; mark [SOLVER-GAP])\n\n",
    "CAMPAIGN_SUMMARY.md": "# CAMPAIGN SUMMARY\n\n",
    "ARCHIVE_LOG.md": "# ARCHIVE LOG (overflow / superseded details, not auto-injected)\n\n",
}

VISIBILITY: Dict[str, List[str]] = {
    "standard": [
        "PRIMITIVES.md", "SYMBOLIC_CARDS.md", "GRAVEYARD.md",
        "ASSUMPTIONS.md", "ACTIVE_LEDGER.md", "CAMPAIGN_SUMMARY.md",
    ],
    "clean_room": ["PRIMITIVES.md", "GRAVEYARD.md", "ASSUMPTIONS.md"],
    "zero_import": [],
}
# Manual reads may inspect the cold archive log; auto-injection must not.
READ_VISIBILITY: Dict[str, List[str]] = {
    "standard": list(BUDGETS),
    "clean_room": list(VISIBILITY["clean_room"]),
    "zero_import": [],
}

WRITE_VISIBILITY: Dict[str, List[str]] = {
    "standard": list(BUDGETS),
    "clean_room": ["GRAVEYARD.md", "ASSUMPTIONS.md"],
    "zero_import": [],
}


class MemoryBudgetError(ValueError):
    pass


def memory_root(workspace: Optional[Path | str] = None) -> Path:
    root = Path(workspace or WORKSPACE_DIR).resolve() / "memory"
    root.mkdir(parents=True, exist_ok=True)
    return root


def memory_path(workspace: Optional[Path | str], name: str) -> Path:
    if name not in BUDGETS:
        raise ValueError(f"unknown live-memory file: {name}")
    return memory_root(workspace) / name


def init_memory(workspace: Optional[Path | str] = None) -> Dict[str, Any]:
    root = memory_root(workspace)
    created = []
    for name, header in HEADERS.items():
        path = root / name
        if not path.exists():
            path.write_text(header, encoding="utf-8")
            created.append(name)
    return {"ok": True, "root": str(root), "created": created, "files": sorted(BUDGETS)}


def _size_bytes(text: str) -> int:
    return len(text.encode("utf-8"))


def memory_status(workspace: Optional[Path | str] = None) -> Dict[str, Any]:
    root = memory_root(workspace)
    files = []
    for name, budget in BUDGETS.items():
        path = root / name
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        size = _size_bytes(text)
        files.append({
            "name": name,
            "exists": path.exists(),
            "bytes": size,
            "budget_bytes": budget,
            "remaining_bytes": None if budget is None else max(0, budget - size),
            "over_budget": budget is not None and size > budget,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] if path.exists() else None,
        })
    return {"ok": True, "root": str(root), "files": files}


def read_memory(workspace: Optional[Path | str], name: str,
                isolation_mode: str = "standard") -> Dict[str, Any]:
    mode = (isolation_mode or "standard").lower()
    if name not in BUDGETS:
        raise ValueError(f"unknown live-memory file: {name}")
    visible = READ_VISIBILITY.get(mode, READ_VISIBILITY["standard"])
    if name not in visible:
        return {"ok": False, "error": f"{name} is not visible under isolation_mode={mode}",
                "isolation_mode": mode}
    init_memory(workspace)
    text = memory_path(workspace, name).read_text(encoding="utf-8")
    return {"ok": True, "name": name, "content": text, "bytes": _size_bytes(text),
            "budget_bytes": BUDGETS[name]}


def write_memory(workspace: Optional[Path | str], name: str, content: str, *,
                 mode: str = "replace", isolation_mode: str = "standard",
                 archive_overflow: bool = False) -> Dict[str, Any]:
    if name not in BUDGETS:
        raise ValueError(f"unknown live-memory file: {name}")
    if mode not in ("replace", "append"):
        raise ValueError("mode must be replace or append")
    iso = (isolation_mode or "standard").lower()
    allowed = WRITE_VISIBILITY.get(iso, WRITE_VISIBILITY["standard"])
    if name not in allowed:
        return {"ok": False, "error": f"writing {name} is not allowed under isolation_mode={iso}"}
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    init_memory(workspace)
    path = memory_path(workspace, name)
    old = path.read_text(encoding="utf-8")
    if mode == "append":
        new = old + ("" if old.endswith("\n") or not old else "\n") + content
    else:
        new = content
    budget = BUDGETS[name]
    if budget is not None and _size_bytes(new) > budget:
        if archive_overflow:
            archive = memory_path(workspace, "ARCHIVE_LOG.md")
            archive.write_text(
                archive.read_text(encoding="utf-8")
                + f"\n## {name} overflow archived\n\n{old}\n",
                encoding="utf-8",
            )
            # Keep the newest tail that fits the budget.
            encoded = new.encode("utf-8")
            new = encoded[-budget:].decode("utf-8", errors="ignore")
        else:
            raise MemoryBudgetError(
                f"{name} would be {_size_bytes(new)} bytes > budget {budget}; "
                "compress or use archive_overflow=true"
            )
    path.write_text(new, encoding="utf-8")
    return {"ok": True, "name": name, "bytes": _size_bytes(new),
            "budget_bytes": budget, "mode": mode, "isolation_mode": iso}


def memory_injection(workspace: Optional[Path | str] = None,
                     isolation_mode: str = "standard",
                     max_chars: int = 24_000,
                     prev_hashes: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    init_memory(workspace)
    mode = (isolation_mode or "standard").lower()
    names = VISIBILITY.get(mode, VISIBILITY["standard"])
    parts = []
    hashes: Dict[str, str] = {}
    changed: List[str] = []
    used = 0
    prev = prev_hashes or {}
    for name in names:
        path = memory_path(workspace, name)
        text = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        hashes[name] = digest
        if prev_hashes is not None and prev.get(name) == digest:
            continue
        changed.append(name)
        chunk = f"### memory/{name}\n\n{text.strip()}\n\n"
        if used + len(chunk) > max_chars:
            chunk = chunk[: max(0, max_chars - used)]
        parts.append(chunk)
        used += len(chunk)
        if used >= max_chars:
            break
    if parts:
        header = ("## Live memory update\n\n" if prev_hashes is not None
                  else "## Live memory snapshot\n\n")
        content = header + "".join(parts)
    else:
        content = ""
    return {
        "ok": True,
        "isolation_mode": mode,
        "content": content,
        "hashes": hashes,
        "changed": changed,
        "status": memory_status(workspace),
    }
