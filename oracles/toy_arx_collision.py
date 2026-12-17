#!/usr/bin/env python3
"""Pinned oracle: 32-bit toy 4-round Davies-Meyer ARX collision."""
import json
import sys

IV_L = 0x6A09
IV_R = 0xE667


def _rol16(value, amount):
    return (((value << amount) & 0xFFFF) | (value >> (16 - amount))) & 0xFFFF


def compress(msg32, rounds=4):
    a, b = IV_L, IV_R
    m0 = (msg32 >> 16) & 0xFFFF
    m1 = msg32 & 0xFFFF
    for r in range(rounds):
        mk = m0 if r % 2 == 0 else m1
        a = (a + b + mk) & 0xFFFF
        b = _rol16(b ^ a, 5 if r % 2 == 0 else 9)
    return (((a ^ IV_L) << 16) | (b ^ IV_R)) & 0xFFFFFFFF


def _parse_hex(value):
    if not isinstance(value, str) or len(value) != 8:
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def main():
    request = json.load(sys.stdin)
    params = (request.get("target") or {}).get("parameters") or {}
    witness = request.get("witness") or {}
    rounds = int(params.get("rounds", 4))
    m1 = _parse_hex(witness.get("m1"))
    m2 = _parse_hex(witness.get("m2"))
    mismatches = []
    if m1 is None or m2 is None:
        mismatches.append("format")
    elif m1 == m2:
        mismatches.append("not_distinct")
    elif compress(m1, rounds) != compress(m2, rounds):
        mismatches.append("no_collision")
    print(json.dumps({"passed": not mismatches, "mismatches": mismatches}))


if __name__ == "__main__":
    main()
