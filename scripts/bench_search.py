r"""Small, reproducible search-latency benchmark.

Usage:
    .\.venv\Scripts\python.exe scripts\bench_search.py
    .\.venv\Scripts\python.exe scripts\bench_search.py --repeat 30
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent import kb  # noqa: E402
from symagent.db import init_db  # noqa: E402

QUERIES = [
    "SM4 线性",
    "PRESENT differential",
    "差分",
    "SHA-256 collision",
    "GIFT rectangle",
    "linear hull",
    "AES",
    "方法卡",
    "impossible differential",
    "SPECK 差分",
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--query", action="append", default=None)
    args = parser.parse_args()
    queries = args.query or QUERIES
    conn = init_db()
    for q in queries:
        kb.search(conn, q, limit=args.limit)
    for q in queries:
        timings = []
        hits = 0
        for _ in range(max(1, args.repeat)):
            started = time.perf_counter()
            result = kb.search(conn, q, limit=args.limit)
            timings.append((time.perf_counter() - started) * 1000.0)
            hits = sum(len(v) for v in result.values())
        ordered = sorted(timings)
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        print(
            f"{q!r:28} median={statistics.median(timings):7.2f}ms "
            f"p95={p95:7.2f}ms results={hits}"
        )
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
