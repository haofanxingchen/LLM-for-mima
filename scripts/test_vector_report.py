"""Generate docs/test-vectors.md from the SQLite test_vectors table."""

from __future__ import annotations

from pathlib import Path

from symagent.config import ROOT
from symagent.db import init_db, query


def main() -> None:
    conn = init_db()
    rows = query(conn, "SELECT * FROM test_vectors ORDER BY cipher_slug, variant, id")
    total = len(rows)
    passed = sum(1 for r in rows if r["verified"])
    lines = [
        "# 测试向量清单（自动生成）",
        "",
        f"> 共 {total} 组，已验证 {passed} 组。由 `scripts/test_vector_report.py` 生成。",
        "",
        "| 算法 | 变体 | Key | Plaintext / Message | Ciphertext / Digest | 来源 | 状态 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        lines.append(
            f"| {r['cipher_slug']} | {r['variant'] or '-'} | `{r['key_hex'] or '-'}` | "
            f"`{r['plaintext_hex'] or '-'}` | `{r['ciphertext_hex'] or '-'}` | "
            f"{r['source'] or '-'} | {'✅' if r['verified'] else '待核'} |"
        )
    out = ROOT / "docs" / "test-vectors.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} ({passed}/{total} verified)")


if __name__ == "__main__":
    main()
