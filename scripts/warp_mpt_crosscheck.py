"""Cross-check the platform WARP implementation against the external mpt model.

Usage:
    python scripts/warp_mpt_crosscheck.py --rounds 5 --active 31
    python scripts/warp_mpt_crosscheck.py --rounds 5 --active 30 31

The script enumerates a small cube over the selected input nibbles, encrypts
with two different fixed keys, and reports output bits whose XOR sum is the
same for both keys.  The same cube can be checked with
``external/mpt/distinguisher/sat/checkcube.py -fi <fixed bit indices>``.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from symagent.ciphers.warp import PERM, RC0, RC1, SBOX  # noqa: E402


def _sbox_key(state: list[int], key: list[int], round_no: int) -> None:
    base = (round_no % 2) * 16
    for i in range(16):
        state[2 * i + 1] ^= SBOX[state[2 * i]] ^ key[base + i]


def encrypt_rounds(nibbles: list[int], key: list[int], rounds: int) -> list[int]:
    state = nibbles[:]
    for round_no in range(rounds):
        _sbox_key(state, key, round_no)
        state[1] ^= RC0[round_no]
        state[3] ^= RC1[round_no]
        temp = state[:]
        for i in range(32):
            state[PERM[i]] = temp[i]
    return state


def nibbles_from_hex(value: str) -> list[int]:
    data = bytes.fromhex(value)
    out: list[int] = []
    for byte in data:
        out.extend([byte >> 4, byte & 0xF])
    return out


def bits_of(state: list[int]) -> list[int]:
    bits: list[int] = []
    for nibble in state:
        bits.extend([(nibble >> 3) & 1, (nibble >> 2) & 1, (nibble >> 1) & 1, nibble & 1])
    return bits


def cube_sums(rounds: int, active: list[int], key_hex: str) -> list[int]:
    key = nibbles_from_hex(key_hex)
    fixed = [0] * 32
    sums = [0] * 128
    for values in itertools.product(range(16), repeat=len(active)):
        state = fixed[:]
        for nibble_index, value in zip(active, values):
            state[nibble_index] = value
        output = bits_of(encrypt_rounds(state, key, rounds))
        for i, bit in enumerate(output):
            sums[i] ^= bit
    return sums


def fixed_bits_excluding(active: list[int]) -> list[int]:
    active_bits = set()
    for nibble in active:
        active_bits.update(range(4 * nibble, 4 * nibble + 4))
    return [i for i in range(128) if i not in active_bits]


def run_mpt(rounds: int, active: list[int], solver: str = "cadical195") -> tuple[set[int], str]:
    workdir = ROOT / "external" / "mpt" / "distinguisher" / "sat"
    cmd = [
        sys.executable,
        "checkcube.py",
        "-nr",
        str(rounds),
        "-fi",
        *map(str, fixed_bits_excluding(active)),
        "-sl",
        solver,
    ]
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        cmd,
        cwd=workdir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
        env=env,
    )
    text = (proc.stdout or "") + (proc.stderr or "")
    positions: list[int] = []
    marker = "Key-Independent bits:"
    if marker in text:
        tail = text.split(marker, 1)[1]
        start = tail.find("[")
        end = tail.find("]", start)
        if start != -1 and end != -1:
            positions = [int(x.strip()) for x in tail[start + 1:end].split(",") if x.strip()]
    return set(positions), text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--active", type=int, nargs="+", required=True)
    parser.add_argument("--keys", nargs="+", default=["00" * 16, "11" * 16])
    parser.add_argument("--key-count", type=int, default=0,
                        help="generate this many deterministic keys from --key-seed instead of --keys")
    parser.add_argument("--key-seed", default="warp-crosscheck")
    parser.add_argument("--random-keys", type=int, default=0,
                        help="generate this many pseudo-random keys from --random-seed")
    parser.add_argument("--random-seed", type=int, default=0)
    parser.add_argument("--solver", default="cadical195")
    args = parser.parse_args()

    keys = args.keys
    if args.key_count:
        keys = [
            hashlib.sha256(f"{args.key_seed}-{i}".encode()).digest()[:16].hex()
            for i in range(args.key_count)
        ]
    if args.random_keys:
        rng = random.Random(args.random_seed)
        keys = [rng.randbytes(16).hex() for _ in range(args.random_keys)]
        print("random keys seed", args.random_seed)

    sums = [cube_sums(args.rounds, args.active, key) for key in keys]
    platform = {i for i in range(128) if all(s[i] == sums[0][i] for s in sums[1:])}
    mpt, text = run_mpt(args.rounds, args.active, args.solver)

    print("rounds", args.rounds, "active nibbles", args.active, "keys", len(keys))
    print("platform key-independent bits", len(platform), sorted(platform))
    print("mpt key-independent bits     ", len(mpt), sorted(mpt))
    print("match", platform == mpt)
    if platform != mpt:
        print("platform-only", sorted(platform - mpt))
        print("mpt-only", sorted(mpt - platform))
        print("mpt output tail:")
        print("\n".join(text.splitlines()[-12:]))
    return 0 if platform == mpt else 1


if __name__ == "__main__":
    raise SystemExit(main())
