"""Audit per-cipher literature and attack coverage.

This is a coverage checklist, not a novelty claim.  It flags ciphers where the
KB has no attack source paper, no verified attack, or whose latest attack source
is older than 2024.  The goal is to make "we thought nobody had done this"
visible as a data gap.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from symagent.db import init_db, query

try:
    from symagent.graph import CIPHER_ALIASES
except Exception:  # pragma: no cover
    CIPHER_ALIASES = {}


def main() -> int:
    conn = init_db()
    ciphers = [dict(r) for r in query(conn, "SELECT slug, name FROM ciphers ORDER BY slug")]
    attacks = [dict(r) for r in query(conn, "SELECT cipher_slug, attack_type, source_slug, year, verified FROM attacks")]
    papers = [dict(r) for r in query(conn, "SELECT slug, title, abstract, year FROM papers WHERE year IS NOT NULL")]

    by_cipher_attacks = defaultdict(list)
    for a in attacks:
        by_cipher_attacks[a["cipher_slug"]].append(a)

    rows = []
    for c in ciphers:
        slug = c["slug"]
        names = [c.get("name") or slug, slug, *CIPHER_ALIASES.get(slug, [])]
        matched = []
        for p in papers:
            haystack = f"{p.get('title') or ''} {p.get('abstract') or ''}"
            if any(
                (len(n) >= 4 or any(ch.isdigit() for ch in n) or n.isupper()) and n in haystack
                for n in names
            ):
                matched.append(p)
        attack_rows = by_cipher_attacks.get(slug, [])
        attack_sources = {a["source_slug"] for a in attack_rows if a.get("source_slug")}
        latest_attack = max((int(a["year"]) for a in attack_rows if a.get("year")), default=None)
        latest_paper = max((int(p["year"]) for p in matched), default=None)
        verified = sum(1 for a in attack_rows if a.get("verified"))
        flags = []
        if not attack_sources:
            flags.append("no_attack_source")
        if latest_attack is None or latest_attack < 2024:
            flags.append("stale_attack_literature")
        if verified == 0:
            flags.append("no_verified_attack")
        if not attack_rows:
            flags.append("no_attacks")
        rows.append(
            {
                "slug": slug,
                "name": c.get("name") or slug,
                "papers": len(matched),
                "attack_sources": len(attack_sources),
                "attacks": len(attack_rows),
                "verified": verified,
                "latest_attack": latest_attack,
                "latest_paper": latest_paper,
                "types": ", ".join(sorted({str(a.get("attack_type")) for a in attack_rows if a.get("attack_type")})),
                "flags": flags,
            }
        )

    rows.sort(key=lambda r: (-len(r["flags"]), r["slug"]))
    out = Path(r"D:\毕设相关\symagent\docs\literature-coverage-audit.md")
    lines = [
        "# Literature / attack coverage audit",
        "",
        "> Generated from the KB.  `stale_attack_literature` means the latest attack",
        "> source is older than 2024; it is a collection hint, not proof that no recent",
        "> work exists.  `no_attack_source` means the attack rows have no paper link.",
        "",
        "| Cipher | Papers | Attack sources | Attacks | Verified | Latest attack | Latest paper | Types | Flags |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['slug']}` | {r['papers']} | {r['attack_sources']} | {r['attacks']} | "
            f"{r['verified']} | {r['latest_attack'] or '-'} | {r['latest_paper'] or '-'} | "
            f"{r['types'] or '-'} | {', '.join(r['flags']) or '-'} |"
        )
    flagged = [r for r in rows if r["flags"]]
    lines += ["", f"Flagged ciphers: **{len(flagged)}/{len(rows)}**", ""]
    notes = {
        "belt": "BelT: 2015 fault, 2018 integral + related-key (related-key later invalidated by 2019 differential paper), "
                "2019 differential, 2021 PhD thesis, 2026 specification translation. Searches on 2026-12-12 found no "
                "2024+ attack paper; the stale flag is expected, not a missing collection.",
        "photon": "PHOTON: 2018 full 12-round zero-sum for 4-bit variants, 2021 P288 5-round integral. The 2021 paper is "
                   "the latest attack source in the KB; no 2024+ PHOTON attack paper was found in the 2026-12-12 search.",
        "gimli": "Gimli: 2021 J. Cryptology paper gives full 24-round distinguisher (2^64); the stale flag only means the "
                 "latest *attack source* is 2021, not that full-round analysis is missing.",
        "xoodoo": "Xoodoo: 2020 ePrint 2020/346 gives practical 12-round zero-sum; later 2024 SymSum papers are indexed "
                  "separately but not as attack rows, so the stale flag is a classification artifact.",
    }
    if notes:
        lines += ["## Checked notes", ""]
        for slug, note in notes.items():
            lines.append(f"- `{slug}`: {note}")
        lines.append("")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote", out)
    for r in flagged[:30]:
        print(r["slug"], r["flags"], "latest_attack", r["latest_attack"], "papers", r["papers"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
