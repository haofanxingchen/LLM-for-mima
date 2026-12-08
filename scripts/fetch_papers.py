"""Download key cryptanalysis papers and extract text for verification."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

import fitz
import requests

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "external" / "papers"
OUT.mkdir(parents=True, exist_ok=True)

PAPERS: Dict[str, str] = {
    "aes-biclique-2011": "https://eprint.iacr.org/2011/449.pdf",
    "present-biclique-2012": "https://eprint.iacr.org/2012/591.pdf",
    "present-diff-linear-2026": "https://eprint.iacr.org/2026/205.pdf",
    "gift-rectangle-2023": "https://eprint.iacr.org/2023/1419.pdf",
    "gift-linear-2021": "https://eprint.iacr.org/2021/1179.pdf",
    "skinny-rectangle-2021": "https://eprint.iacr.org/2021/856.pdf",
    "simon-linear-2015": "https://eprint.iacr.org/2015/666.pdf",
    "simon-differential-2013": "https://eprint.iacr.org/2013/526.pdf",
    "speck-lea-differential-2016": "https://eprint.iacr.org/2016/209.pdf",
    "sm4-differential-2010": "https://eprint.iacr.org/2010/062.pdf",
    "sm4-multilinear-2013": "https://eprint.iacr.org/2013/626.pdf",
    "sm4-linear-2017": "https://downloads.hindawi.com/journals/scn/2017/1461520.pdf",
    "ascon-cube-2021": "https://eprint.iacr.org/2021/194.pdf",
    "sha256-collision-38-2026": "https://eprint.iacr.org/2026/2913.pdf",
    "sha256-collision-39-2026": "https://eprint.iacr.org/2026/2867.pdf",
    "sm3-collision-2026": "https://eprint.iacr.org/2026/2700.pdf",
    "sha3-collision-2019": "https://eprint.iacr.org/2019/147.pdf",
    "craft-full-2026": "https://eprint.iacr.org/2026/3024.pdf",
    "zuc256-linear-2019": "https://eprint.iacr.org/2019/1352.pdf",
    "zuc256-modular-2021": "https://eprint.iacr.org/2021/1104.pdf",
    "tezcan-impossible-present": "http://cihangir.forgottenlance.com/papers/ICACM_Extended_Abstract.pdf",
    "tezcan-thesis": "http://cihangir.forgottenlance.com/papers/phd_thesis_cihangir_tezcan.pdf",
}


def main() -> None:
    headers = {"User-Agent": "Mozilla/5.0 SymAgent research"}
    for slug, url in PAPERS.items():
        pdf_path = OUT / f"{slug}.pdf"
        txt_path = OUT / f"{slug}.txt"
        if txt_path.exists():
            print("SKIP", slug)
            continue
        try:
            resp = requests.get(url, headers=headers, timeout=60)
            resp.raise_for_status()
            pdf_path.write_bytes(resp.content)
            doc = fitz.open(pdf_path)
            text = "\n".join(page.get_text() for page in doc)
            txt_path.write_text(text, encoding="utf-8")
            print(f"OK   {slug}: {len(text)} chars, {doc.page_count} pages")
        except Exception as exc:
            print(f"FAIL {slug}: {exc}")


if __name__ == "__main__":
    main()
