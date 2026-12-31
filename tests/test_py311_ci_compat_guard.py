"""Permanent Python 3.11 CI Syntax & PEP-701 Compatibility Guard.

GitHub Actions CI runs Python 3.11 while local development may run Python 3.12/3.13+.
This fast guard parses every `.py` file under `src/` and `tests/` with Python 3.11 grammar
and rejects PEP-701-only f-string constructs (backslashes or same-quote nesting inside `{...}`)
as well as UTF-8 BOM prefixes so CI syntax errors are caught locally before pushing.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.fast
def test_all_python_files_compatible_with_python_311_ci():
    issues: list[str] = []
    targets = sorted(list((ROOT / "src").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")))
    assert len(targets) >= 200

    for path in targets:
        raw = path.read_bytes()
        rel = path.relative_to(ROOT).as_posix()
        if raw.startswith(b"\xef\xbb\xbf"):
            issues.append(f"{rel}:1 UTF-8 BOM detected")
        src = raw.decode("utf-8-sig")
        try:
            tree = ast.parse(src, filename=rel, feature_version=(3, 11))
        except SyntaxError as exc:
            issues.append(f"{rel}:{exc.lineno} Python 3.11 SyntaxError: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.JoinedStr):
                continue
            seg = ast.get_source_segment(src, node) or ""
            q1 = seg.lstrip("fFrRuUbB")
            is_triple = q1.startswith('"""') or q1.startswith("'''")
            for val in node.values:
                if not isinstance(val, ast.FormattedValue):
                    continue
                vseg = ast.get_source_segment(src, val) or ""
                if "\\" in vseg:
                    issues.append(f"{rel}:{val.lineno} backslash inside f-string expression: {vseg[:100]}")
                if not is_triple and q1.startswith('"') and '"' in vseg:
                    issues.append(f"{rel}:{val.lineno} double-quote inside double-quoted f-string: {vseg[:100]}")
                if not is_triple and q1.startswith("'") and "'" in vseg:
                    issues.append(f"{rel}:{val.lineno} single-quote inside single-quoted f-string: {vseg[:100]}")
                if not is_triple and "\n" in vseg:
                    issues.append(f"{rel}:{val.lineno} newline inside single-line f-string: {vseg[:100]}")

    assert issues == [], "Python 3.11 CI compatibility issues found:\n" + "\n".join(issues)
