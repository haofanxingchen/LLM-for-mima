"""Permanent Python 3.11 CI Syntax & Pre-PEP-701 Lexer Compatibility Guard.

GitHub Actions CI runs Python 3.11 while local development may run Python 3.12/3.13+.
This guard parses every `.py` file under `src/` and `tests/` with Python 3.11 AST grammar
AND runs a strict token-level pre-PEP-701 f-string lexer check rejecting:
  - ANY enclosing quote delimiter (', ", ''', or \"\"\") appearing inside `{...}` expressions;
  - ANY backslash `\\` inside `{...}` expressions;
  - Comments `#` or raw newlines inside single-quoted f-string `{...}` expressions;
  - UTF-8 BOM prefixes (`U+FEFF`).
"""

from __future__ import annotations

import ast
import io
import tokenize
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
            ast.parse(src, filename=rel, feature_version=(3, 11))
        except SyntaxError as exc:
            issues.append(f"{rel}:{exc.lineno} Python 3.11 SyntaxError: {exc.msg}")
            continue

        # Strict pre-PEP-701 token-level f-string lexer check (when running on Python 3.12+;
        # on Python 3.11 itself, ast.parse above already enforces Python 3.11's native lexer!)
        if not hasattr(tokenize, "FSTRING_START"):
            continue
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
        stack: list[list] = []  # [outer_delim, is_triple, start_line, brace_depth]
        for tok in toks:
            if tok.type == tokenize.FSTRING_START:
                q = tok.string.lstrip("fFrRuUbB")
                is_tri = q in ('"""', "'''")
                for eq, etri, eln, _ in stack:
                    if eq in tok.string or (not etri and eq in q):
                        issues.append(f"{rel}:{tok.start[0]} nested f-string reuses outer delimiter {eq!r} from line {eln}")
                stack.append([q, is_tri, tok.start[0], 0])
            elif tok.type == tokenize.FSTRING_END:
                if stack:
                    stack.pop()
            elif stack:
                cur = stack[-1]
                if tok.type == tokenize.OP and tok.string == "{":
                    cur[3] += 1
                elif tok.type == tokenize.OP and tok.string == "}":
                    cur[3] = max(0, cur[3] - 1)
                elif cur[3] > 0:
                    if tok.type in (tokenize.NL, tokenize.NEWLINE) and not cur[1]:
                        issues.append(f"{rel}:{tok.start[0]} multiline expression inside single-line f-string (opened line {cur[2]})")
                    if tok.type == tokenize.COMMENT:
                        issues.append(f"{rel}:{tok.start[0]} comment inside f-string expression")
                    if "\\" in tok.string:
                        issues.append(f"{rel}:{tok.start[0]} backslash inside f-string expression: {tok.string!r}")
                    for eq, _, eln, _ in stack:
                        if eq in tok.string:
                            issues.append(
                                f"{rel}:{tok.start[0]} outer f-string delimiter {eq!r} (line {eln}) reused in token {tok.string!r}"
                            )

    assert issues == [], "Python 3.11 CI compatibility issues found:\n" + "\n".join(issues)
