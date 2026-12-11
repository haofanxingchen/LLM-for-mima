"""Grid experiment: mpt certification vs multi-key empirical WARP integral sets.

For several small cubes and round counts, compare:
  * mpt/checkcube key-independent output bits (certified lower bound);
  * platform WARP enumeration over 256 pseudo-random keys (empirical candidate).

The output is a JSON/CSV table plus a Markdown summary.  This is a methodology
benchmark, not a new attack.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from warp_mpt_crosscheck import cube_sums, fixed_bits_excluding, run_mpt  # noqa: E402

OUT = ROOT / "data" / "reports" / "warp-mpt-gap-grid-20261212.json"


def platform_set(rounds: int, active: list[int], keys: int, seed: int) -> set[int]:
    rng = random.Random(seed)
    key_list = [rng.randbytes(16).hex() for _ in range(keys)]
    sums = [cube_sums(rounds, active, key) for key in key_list]
    return {i for i in range(128) if all(s[i] == sums[0][i] for s in sums[1:])}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keys", type=int, default=256)
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()

    active_sets = [
        [31],
        [30, 31],
        [0, 31],
        [15, 16],
        [0, 15],
    ]
    rounds_list = [8, 9, 10, 11, 12]
    rows = []
    for active in active_sets:
        for rounds in rounds_list:
            platform = platform_set(rounds, active, args.keys, args.seed)
            mpt, _ = run_mpt(rounds, active)
            rows.append(
                {
                    "rounds": rounds,
                    "active": active,
                    "platform": len(platform),
                    "mpt": len(mpt),
                    "platform_only": sorted(platform - mpt),
                    "mpt_only": sorted(mpt - platform),
                    "match": platform == mpt,
                }
            )
            print(rows[-1], flush=True)

    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"keys": args.keys, "seed": args.seed, "rows": rows}, ensure_ascii=False, indent=2), encoding="utf-8")
    print("wrote", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
