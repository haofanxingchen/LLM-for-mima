#!/usr/bin/env python3
"""Portable environment and readiness verifier for SymAgent.

Zero third-party dependency beyond the platform's documented requirements:
  python scripts/verify_portable_env.py
  python scripts/verify_portable_env.py --json --run-tests
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def _module_status(name: str, required: bool) -> dict:
    ok = bool(importlib.util.find_spec(name))
    return {"name": name, "ok": ok, "required": required}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--run-tests", action="store_true", help="run a fast targeted pytest subset")
    args = parser.parse_args(argv)

    checks = {}
    failures = 0
    warnings = 0
    py_ok = sys.version_info >= (3, 10)
    checks["python"] = {"ok": py_ok, "version": platform.python_version(), "required": ">=3.10"}
    failures += 0 if py_ok else 1

    checks["layout"] = {
        "ok": (ROOT / "src" / "symagent").is_dir() and (ROOT / "kb").is_dir()
              and (ROOT / "configs" / "platform.yaml").is_file(),
        "root": str(ROOT),
    }
    failures += 0 if checks["layout"]["ok"] else 1

    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))
    sys.path.insert(0, str(ROOT))
    mods = []
    for name, required in (
        ("yaml", True), ("flask", True), ("requests", True), ("bs4", True),
        ("rich", True), ("pysat", True), ("ortools", True), ("z3", True),
        ("Crypto", True), ("pytest", False), ("pypdf", False),
    ):
        item = _module_status(name, required)
        mods.append(item)
        if not item["ok"]:
            if required:
                failures += 1
            else:
                warnings += 1
    checks["modules"] = {"ok": all(m["ok"] for m in mods if m["required"]), "items": mods}

    dirs = [ROOT / "data", ROOT / "workspace", ROOT / "data" / "artifacts", ROOT / "data" / "reports"]
    dir_ok = True
    for path in dirs:
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except Exception:
            dir_ok = False
    checks["writable_dirs"] = {"ok": dir_ok, "dirs": [str(p) for p in dirs]}
    failures += 0 if dir_ok else 1

    try:
        from symagent import db_audit
        from symagent.db import init_db
        conn = init_db()
        audit = db_audit.audit(conn)
        db_ok = audit["db"]["integrity"] == "ok"
        checks["database"] = {"ok": db_ok, "integrity": audit["db"]["integrity"],
                              "fts": audit["fts"], "validate": None}
        if db_ok:
            from symagent import kb
            warnings_list = kb.validate(conn)
            errors = sum(1 for w in warnings_list if w.get("level") == "error")
            warns = sum(1 for w in warnings_list if w.get("level") == "warn")
            checks["database"]["validate"] = {"errors": errors, "warnings": warns}
            if errors:
                failures += 1
            elif warns:
                warnings += 1
        else:
            failures += 1
    except Exception as exc:
        checks["database"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["cli"] = {"ok": (ROOT / "src" / "symagent" / "cli.py").is_file()}
    if not checks["cli"]["ok"]:
        failures += 1

    checks["oracles"] = {"ok": True, "items": []}
    try:
        from symagent import oracle
        for item in oracle.list_challenges():
            status = oracle.challenge_status(item)
            checks["oracles"]["items"].append({
                "challenge_id": item.get("challenge_id"),
                "ok": status["ok"],
            })
            if not status["ok"]:
                checks["oracles"]["ok"] = False
                failures += 1
    except Exception as exc:
        checks["oracles"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["aes_square"] = {"ok": False}
    try:
        from symagent.analysis import aes_integral
        attack = aes_integral.square_attack(4, sets=3, seed=42)
        checks["aes_square"] = {
            "ok": bool(attack.get("verified") and attack.get("key_matched")),
            "status": attack.get("status"),
            "rounds": attack.get("rounds"),
            "boundary": "4/10 reduced-round AES-128; not full AES",
            "data_log2": attack.get("data_log2"),
        }
        if not checks["aes_square"]["ok"]:
            failures += 1
    except Exception as exc:
        checks["aes_square"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["aes_fault"] = {"ok": False}
    try:
        from symagent.analysis import aes_fault
        dfa = aes_fault.fault_attack(rounds=10, faults_per_byte=5, seed=42)
        checks["aes_fault"] = {
            "ok": bool(dfa.get("verified") and dfa.get("key_matched")),
            "status": dfa.get("status"),
            "rounds": dfa.get("rounds"),
            "faults_total": dfa.get("faults_total"),
            "boundary": "single-bit fault model at final-round input; NOT a black-box break",
        }
        if not checks["aes_fault"]["ok"]:
            failures += 1
    except Exception as exc:
        checks["aes_fault"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["aes_blackbox_campaign"] = {"ok": False}
    try:
        from symagent.analysis import aes_blackbox_campaign
        camp = aes_blackbox_campaign.run_campaign(
            10, seed=1, active_timeout=1.0, active_workers=2,
            integral_trials=1, local_inversion_bits=(8, 12), local_inversion_trials=6,
        )
        checks["aes_blackbox_campaign"] = {
            "ok": bool(
                camp.get("verified")
                and camp.get("practical_blackbox_break") is False
                and camp.get("blackbox_key_recovered") is False
                and camp.get("status") == "no_practical_blackbox_break"
            ),
            "status": camp.get("status"),
            "practical_blackbox_break": camp.get("practical_blackbox_break"),
            "combinations": len(camp.get("combination_attempts") or []),
            "boundary": "single-key black-box 10-round AES-128 negative-result audit; no key recovered",
        }
        if not checks["aes_blackbox_campaign"]["ok"]:
            failures += 1
    except Exception as exc:
        checks["aes_blackbox_campaign"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["aes_method_transfer"] = {"ok": False}
    try:
        from symagent.analysis import aes_method_transfer
        lab = aes_method_transfer.run_transfer_lab(
            10, seed=1, cube_dim8=1, cube_dim12=0, cube_dim16=0, cube_dim20=0,
            structured_cubes=0, yoyo_trials=3, subspace_samples=36,
            sat_rounds=(10,), sat_timeout=0.5, sat_partial_tests=(),
        )
        checks["aes_method_transfer"] = {
            "ok": bool(
                lab.get("verified")
                and lab.get("practical_blackbox_break") is False
                and lab.get("blackbox_key_recovered") is False
                and lab.get("status") == "no_practical_blackbox_break"
            ),
            "status": lab.get("status"),
            "probes": len(lab.get("probes") or {}),
            "hybrids": len(lab.get("hybrid_attempts") or []),
            "boundary": "cross-cipher method-transfer probes; negative result, no key recovered",
        }
        if not checks["aes_method_transfer"]["ok"]:
            failures += 1
    except Exception as exc:
        checks["aes_method_transfer"] = {"ok": False, "error": str(exc)}
        failures += 1

    checks["aes_retracing_boomerang"] = {"ok": False}
    try:
        from symagent.analysis import aes_retracing_boomerang
        rb = aes_retracing_boomerang.retracing_boomerang_attack(
            rounds=5, key_hex="000102030405060708090a0b0c0d0e0f", seed=42,
            max_base_pairs=1, max_friend_pairs=256, rotation_seeds=(42, 21, 33, 152),
        )
        rb["verification"] = aes_retracing_boomerang.verify_attack(
            rb, expected_key_hex="000102030405060708090a0b0c0d0e0f",
        )
        checks["aes_retracing_boomerang"] = {
            "ok": bool(rb.get("verification", {}).get("ok") and rb.get("key_matched")),
            "status": rb.get("status"),
            "rounds": rb.get("rounds"),
            "boundary": "5/10 reduced-round AES-128 retracing boomerang (ACC); NOT 10-round AES",
        }
        if not checks["aes_retracing_boomerang"]["ok"]:
            failures += 1
    except Exception as exc:
        checks["aes_retracing_boomerang"] = {"ok": False, "error": str(exc)}
        failures += 1

    test_result = None
    if args.run_tests:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        cmd = [sys.executable, "-m", "pytest", "tests/test_platform_audit.py",
               "tests/test_agent_sessions.py", "-q"]
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env,
                              capture_output=True, text=True, timeout=300)
        test_result = {"ok": proc.returncode == 0, "returncode": proc.returncode,
                       "tail": (proc.stdout or proc.stderr or "")[-1000:]}
        if proc.returncode != 0:
            failures += 1
        checks["tests"] = test_result

    report = {
        "ok": failures == 0,
        "failures": failures,
        "warnings": warnings,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "root": str(ROOT),
        "checks": checks,
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("SymAgent portable environment check")
        print(f"  root : {ROOT}")
        print(f"  python: {platform.python_version()} ({platform.platform()})")
        print(f"  layout: {'OK' if checks['layout']['ok'] else 'FAIL'}")
        missing = [m["name"] for m in mods if not m["ok"] and m["required"]]
        optional = [m["name"] for m in mods if not m["ok"] and not m["required"]]
        print(f"  required modules: {'OK' if not missing else 'MISSING ' + ', '.join(missing)}")
        if optional:
            print(f"  optional missing : {', '.join(optional)}")
        print(f"  writable dirs: {'OK' if dir_ok else 'FAIL'}")
        print(f"  database: {'OK' if checks['database'].get('ok') else 'FAIL'}"
              f" (integrity={checks['database'].get('integrity')})")
        print(f"  oracles: {'OK' if checks['oracles'].get('ok') else 'FAIL'}"
              f" ({len(checks['oracles'].get('items', []))} challenges)")
        print(f"  aes square attack: {'OK' if checks['aes_square'].get('ok') else 'FAIL'}"
              f" (rounds={checks['aes_square'].get('rounds')}, 4/10 reduced-round)")
        print(f"  aes 10-round fault DFA: {'OK' if checks['aes_fault'].get('ok') else 'FAIL'}"
              f" (rounds={checks['aes_fault'].get('rounds')}/10, single-bit fault model only)")
        print(f"  aes 10-round black-box campaign: {'OK' if checks['aes_blackbox_campaign'].get('ok') else 'FAIL'}"
              f" (status={checks['aes_blackbox_campaign'].get('status')}, negative result; no key recovered)")
        print(f"  aes cross-cipher method-transfer lab: {'OK' if checks['aes_method_transfer'].get('ok') else 'FAIL'}"
              f" (status={checks['aes_method_transfer'].get('status')}, probes={checks['aes_method_transfer'].get('probes')}, negative result)")
        print(f"  aes 5-round retracing boomerang: {'OK' if checks['aes_retracing_boomerang'].get('ok') else 'FAIL'}"
              f" (rounds={checks['aes_retracing_boomerang'].get('rounds')}/10, public reduced-round baseline)")
        if test_result is not None:
            print(f"  smoke tests: {'OK' if test_result['ok'] else 'FAIL'}")
        print(f"Summary: failures={failures} warnings={warnings}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
