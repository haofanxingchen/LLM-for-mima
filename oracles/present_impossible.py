#!/usr/bin/env python3
"""Pinned oracle: verify an impossible differential pair using the platform prover."""
import json
import sys


def main():
    request = json.load(sys.stdin)
    params = (request.get("target") or {}).get("parameters") or {}
    witness = request.get("witness") or {}
    cipher = str(params.get("cipher", "present")).lower()
    rounds = int(params.get("rounds", 3))
    mismatches = []
    try:
        input_diff = int(str(witness.get("input_diff", "")), 16)
        output_diff = int(str(witness.get("output_diff", "")), 16)
    except Exception:
        print(json.dumps({"passed": False, "mismatches": ["format"]}))
        return
    try:
        from symagent.analysis import impossible
        result = impossible.check_for(cipher, rounds, input_diff, output_diff,
                                      timeout=15.0, workers=4)
    except Exception as exc:
        print(json.dumps({"passed": False, "mismatches": [f"oracle_error:{exc}"]}))
        return
    if result.status != "impossible":
        mismatches.append(f"status:{result.status}")
    print(json.dumps({
        "passed": not mismatches,
        "mismatches": mismatches,
        "status": result.status,
        "cipher": cipher,
        "rounds": rounds,
    }))


if __name__ == "__main__":
    main()
