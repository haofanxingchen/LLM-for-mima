"""Empirical integral search for reduced-round Bel-T-256.

Given a set of active bit positions (at most ~20), enumerate all 2^k values,
encrypt for several random keys, and report output bits whose XOR is zero for
every tested key.  This is empirical evidence only; it is not a proof.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from belt_ref import Belt256


def block_from_bits(bits: list[int], base: int = 0) -> bytes:
    x = base
    for b in bits:
        x |= 1 << (127 - b)
    return x.to_bytes(16, "big")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--active", required=True, help="comma-separated bit positions 0..127")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--keys", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--limit", type=int, default=1 << 20)
    parser.add_argument("--base-seed", type=int, default=None, help="random fixed non-active bits")
    args = parser.parse_args()

    active = [int(x) for x in args.active.split(",") if x.strip()]
    if len(active) > 20:
        raise SystemExit("too many active bits for exhaustive enumeration")
    if 1 << len(active) > args.limit:
        raise SystemExit("cube exceeds --limit")
    rng = random.Random(args.seed)
    base = 0
    if args.base_seed is not None:
        base = int.from_bytes(random.Random(args.base_seed).randbytes(16), "big")
        for b in active:
            base &= ~(1 << (127 - b))
    common = None
    for ki in range(args.keys):
        key = rng.randbytes(32)
        cipher = Belt256(key)
        total = 0
        for mask in range(1 << len(active)):
            bits = []
            for j, b in enumerate(active):
                if (mask >> j) & 1:
                    bits.append(b)
            ct = cipher.encrypt(block_from_bits(bits, base))
            total ^= int.from_bytes(ct, "big")
        zero = {i for i in range(128) if ((total >> (127 - i)) & 1) == 0}
        common = zero if common is None else (common & zero)
        print(f"key {ki}: zero={len(zero)} common={len(common)}", flush=True)
    print("common zero bits:", sorted(common))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
