#!/usr/bin/env python3
"""Pinned oracle: compare two 3-bit S-boxes by DDT and Walsh maxima."""
import json
import sys


def metrics(box):
    if not isinstance(box, list) or any(type(x) is not int for x in box) or sorted(box) != list(range(8)):
        raise ValueError("expected a permutation of 0..7")
    max_d = 0
    for a in range(1, 8):
        for b in range(8):
            count = sum((box[x] ^ box[x ^ a]) == b for x in range(8))
            max_d = max(max_d, count)
    max_w = 0
    for u in range(1, 8):
        for v in range(1, 8):
            total = sum(
                -1 if (((x & u).bit_count() ^ (sbox & v).bit_count()) & 1) else 1
                for x, sbox in enumerate(box)
            )
            max_w = max(max_w, abs(total))
    return {"D": max_d, "W": max_w}


def main():
    request = json.load(sys.stdin)
    params = (request.get("target") or {}).get("parameters") or {}
    witness = request.get("witness") or {}
    try:
        expected = {"A": metrics(params["A"]), "B": metrics(params["B"])}
    except Exception as exc:
        print(json.dumps({"passed": False, "mismatches": [f"bad_params:{exc}"]}))
        return
    mismatches = []
    for label in ("A", "B"):
        part = witness.get(label)
        if not isinstance(part, dict) or part.get("D") != expected[label]["D"] or part.get("W") != expected[label]["W"]:
            mismatches.append(label)
    better = "none"
    if (expected["A"]["D"] < expected["B"]["D"]
            and expected["A"]["W"] < expected["B"]["W"]):
        better = "A"
    elif (expected["B"]["D"] < expected["A"]["D"]
          and expected["B"]["W"] < expected["A"]["W"]):
        better = "B"
    if witness.get("better") != better:
        mismatches.append("better")
    print(json.dumps({
        "passed": not mismatches,
        "mismatches": mismatches,
        "expected": expected,
        "better": better,
    }))


if __name__ == "__main__":
    main()
