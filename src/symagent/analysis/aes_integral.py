"""AES Square/integral cryptanalysis (runnable reduced-round key recovery).

Boundary
--------
This module implements the classic *Square* integral property for AES-128:

* 3 full AES rounds (SubBytes, ShiftRows, MixColumns, AddRoundKey) with one
  active input byte (the byte takes all 256 values) XOR to zero in every one
  of the 16 output bytes;
* adding a final AES round (SubBytes, ShiftRows, AddRoundKey; no MixColumns)
  yields a runnable key-recovery attack on **4-round AES-128**.  Guess one
  byte of the last round key, apply InvSubBytes, and test the balanced sum;
  with enough independent integral sets all 16 last-round key bytes are
  determined, and the AES-128 key schedule is inverted to recover the master
  key.

Lower reduced round counts (1..3) have a degenerate balance filter (some or
all wrong key bytes also pass), and 5+ rounds need larger-data/partial-sum
extensions that are not implemented here.  Full AES-128 is not broken.  Every
result reports its round boundary, data complexity, time model and independent
re-encryption verification.
"""

from __future__ import annotations

import itertools
import json
import math
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..ciphers import aes

BLOCK_BYTES = 16
FULL_ROUNDS = 10
VARIANT_SPECS = {
    "AES-128": (16, 10),
    "AES-192": (24, 12),
    "AES-256": (32, 14),
}


def _normalize_variant(value: Optional[str]) -> str:
    name = str(value or "AES-128").strip().upper().replace("_", "-")
    if name in ("AES128", "AES-128"):
        return "AES-128"
    if name in ("AES192", "AES-192"):
        return "AES-192"
    if name in ("AES256", "AES-256"):
        return "AES-256"
    raise ValueError("variant must be AES-128, AES-192 or AES-256")


def _coerce_key(key: Any, key_hex: Optional[str], *,
                allow_all_sizes: bool = False,
                variant: Optional[str] = None) -> Optional[bytes]:
    raw = key if key is not None else key_hex
    if raw is None:
        return None
    if isinstance(raw, bytes):
        value = raw
    else:
        value = bytes.fromhex(str(raw).strip())
    if allow_all_sizes:
        if len(value) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        if variant:
            expected = VARIANT_SPECS[_normalize_variant(variant)][0]
            if len(value) != expected:
                raise ValueError(f"key length does not match variant {variant}")
    elif len(value) != 16:
        raise ValueError("AES-128 key must be 16 bytes (32 hex characters)")
    return value


def _variant_from_key(key: bytes) -> str:
    return {16: "AES-128", 24: "AES-192", 32: "AES-256"}.get(len(key), "AES-128")


def _log2(value: float) -> float:
    return math.log2(value) if value > 0 else 0.0


def integral_sets(active_byte: int = 0, *, sets: int = 1, seed: int = 0,
                  bases: Optional[Sequence[bytes]] = None) -> List[Dict[str, Any]]:
    """Generate independent 256-element integral plaintext sets.

    Each set has every other byte constant and ``active_byte`` running over
    all 256 byte values.
    """
    if not 0 <= int(active_byte) < BLOCK_BYTES:
        raise ValueError("active_byte must be in 0..15")
    if int(sets) < 1:
        raise ValueError("sets must be >= 1")
    rng = random.Random(int(seed))
    out: List[Dict[str, Any]] = []
    if bases is not None:
        supplied = [bytes(b) for b in bases]
        sets = len(supplied)
    else:
        supplied = []
    for index in range(int(sets)):
        if index < len(supplied):
            base = bytearray(supplied[index])
            if len(base) != 16:
                raise ValueError("base must be 16 bytes")
        else:
            base = bytearray(rng.randrange(256) for _ in range(BLOCK_BYTES))
        base[active_byte] = 0
        plaintexts = []
        for value in range(256):
            block = bytearray(base)
            block[active_byte] = value
            plaintexts.append(bytes(block))
        out.append({"set": index, "base": bytes(base), "plaintexts": plaintexts})
    return out


def distinguish(rounds: int = 3, *, trials: int = 3, active_byte: int = 0,
                seed: int = 0, key_hex: Optional[str] = None,
                full_rounds: bool = True,
                variant: Optional[str] = None) -> Dict[str, Any]:
    """Evaluate the byte-wise integral (balanced XOR) property for AES.

    For ``rounds=3, full_rounds=True`` the classic Square property predicts all
    16 output bytes have XOR sum zero for every key and every input set, for
    AES-128/192/256 alike (the property is independent of key schedule and key
    size).  For other round counts the result is an empirical observation only.
    """
    rounds = int(rounds)
    key_len, max_rounds = VARIANT_SPECS[_normalize_variant(variant)]
    fixed_key = _coerce_key(None, key_hex, allow_all_sizes=True,
                            variant=variant if key_hex else None) if key_hex else None
    if fixed_key is not None and variant is None:
        variant = _variant_from_key(fixed_key)
        key_len, max_rounds = VARIANT_SPECS[variant]
    variant = _normalize_variant(variant)
    key_len, max_rounds = VARIANT_SPECS[variant]
    if not 1 <= rounds <= max_rounds:
        raise ValueError(f"rounds must be between 1 and {max_rounds} for {variant}")
    trials = max(1, int(trials))
    active_byte = int(active_byte)
    if not 0 <= active_byte < BLOCK_BYTES:
        raise ValueError("active_byte must be in 0..15")
    rng = random.Random(int(seed))
    t0 = time.time()
    evidence: List[Dict[str, Any]] = []
    common_balanced: Optional[set] = None
    for trial in range(trials):
        key = fixed_key or bytes(rng.randrange(256) for _ in range(key_len))
        base = bytes(rng.randrange(256) for _ in range(BLOCK_BYTES))
        base = bytes(base[:active_byte] + b"\x00" + base[active_byte + 1:])
        acc = bytearray(BLOCK_BYTES)
        for value in range(256):
            block = bytearray(base)
            block[active_byte] = value
            ct = aes.encrypt_block(bytes(block), key, rounds,
                                   final_mixcolumns=full_rounds)
            for i in range(BLOCK_BYTES):
                acc[i] ^= ct[i]
        balanced = {i for i in range(BLOCK_BYTES) if acc[i] == 0}
        common_balanced = balanced if common_balanced is None else (common_balanced & balanced)
        evidence.append({
            "trial": trial,
            "key_hex": key.hex(),
            "base_hex": base.hex(),
            "xor_hex": bytes(acc).hex(),
            "balanced_bytes": sorted(balanced),
        })
    balanced_bytes = sorted(common_balanced or set())
    mask = 0
    for index in balanced_bytes:
        mask |= 1 << (15 - index)
    exact_theory = rounds == 3 and bool(full_rounds)
    all_balanced = len(balanced_bytes) == BLOCK_BYTES
    if exact_theory:
        boundary = (
            f"3 full {variant} rounds (MixColumns also in round 3); 1 active input byte "
            "-> every one of the 16 output bytes has XOR sum 0 over the 256-text set. "
            "Classic Square integral distinguisher; not a full-round distinguisher."
        )
    else:
        boundary = (
            f"empirical byte-wise XOR balance for {rounds} {variant} round(s), "
            f"full_rounds={bool(full_rounds)}; observed on {trials} sampled key/set "
            "trials, not a proof unless rounds=3 with full_rounds=True."
        )
    return {
        "cipher": "aes",
        "variant": variant,
        "method": "integral",
        "kind": "integral-distinguisher",
        "objective": "balanced",
        "rounds": rounds,
        "full_rounds": bool(full_rounds),
        "distinguisher_rounds": rounds,
        "total_rounds": max_rounds,
        "key_bits": key_len * 8,
        "active_byte": active_byte,
        "data": 256,
        "data_log2": 8.0,
        "trials": trials,
        "balanced_bytes": balanced_bytes,
        "balanced_bytes_count": len(balanced_bytes),
        "balanced_byte_mask": f"{mask:04x}",
        "status": "balanced" if exact_theory and all_balanced else (
            "partial_balance" if balanced_bytes else "no_balance"
        ),
        "verified": bool(exact_theory and all_balanced),
        "model_boundary": boundary,
        "message": (
            "all 16 bytes balanced on every trial" if all_balanced
            else f"{len(balanced_bytes)}/16 bytes balanced on every trial"
        ),
        "solve_seconds": round(time.time() - t0, 4),
        "evidence": evidence,
        "probability_log2": None,
        "error": None,
    }


def _balance_candidates(ciphertext_sets: List[List[bytes]], position: int) -> set:
    """Return key-byte guesses k with XOR_i InvS(C_i[position] ^ k) == 0 per set."""
    inv = aes.INV_SBOX
    # Precompute the 256-byte row used for each ciphertext byte value once.
    rows = [[inv[c ^ k] for k in range(256)] for c in range(256)]
    candidates: Optional[set] = None
    for cts in ciphertext_sets:
        acc = bytearray(256)
        for ct in cts:
            row = rows[ct[position]]
            for k in range(256):
                acc[k] ^= row[k]
        passing = {k for k in range(256) if acc[k] == 0}
        candidates = passing if candidates is None else (candidates & passing)
        if not candidates:
            return set()
    return candidates or set()


def square_attack(rounds: int = 4, *, sets: int = 3, active_byte: int = 0,
                  key: Any = None, key_hex: Optional[str] = None,
                  seed: int = 0, max_combinations: int = 512,
                  method: str = "integral") -> Dict[str, Any]:
    """Run the Square integral key-recovery attack on 1..4 round AES-128.

    Returns a machine-verifiable result containing the recovered last-round
    key and master key, plus independent re-encryption verification.
    """
    rounds = int(rounds)
    if rounds != 4:
        raise ValueError(
            "AES Square integral key recovery is implemented for 4-round AES-128 "
            "(3 full rounds + final round without MixColumns) only. Rounds 1..3 "
            "have a degenerate balance filter, and 5+ rounds need larger-data/"
            "partial-sum extensions (not implemented); full 10-round AES-128 is not broken."
        )
    sets = int(sets)
    if not 1 <= sets <= 16:
        raise ValueError("sets must be between 1 and 16")
    active_byte = int(active_byte)
    if not 0 <= active_byte < BLOCK_BYTES:
        raise ValueError("active_byte must be in 0..15")
    provided_key = _coerce_key(key, key_hex)
    rng = random.Random(int(seed))
    actual_key = provided_key or bytes(rng.randrange(256) for _ in range(BLOCK_BYTES))
    t0 = time.time()

    plaintext_sets = integral_sets(active_byte, sets=sets, seed=int(seed) ^ 0x5A5A, bases=None)
    ciphertext_sets: List[List[bytes]] = []
    plaintext_lists: List[List[bytes]] = []
    for item in plaintext_sets:
        pts = item["plaintexts"]
        cts = [aes.encrypt_block(pt, actual_key, rounds) for pt in pts]
        plaintext_lists.append(pts)
        ciphertext_sets.append(cts)

    candidate_list: List[List[int]] = []
    ambiguous_positions: List[int] = []
    failed_positions: List[int] = []
    for pos in range(BLOCK_BYTES):
        cands = _balance_candidates(ciphertext_sets, pos)
        if not cands:
            failed_positions.append(pos)
        if len(cands) > 1:
            ambiguous_positions.append(pos)
        candidate_list.append(sorted(cands))

    search_ops = BLOCK_BYTES * 256 * 256 * sets
    base_info: Dict[str, Any] = {
        "cipher": "aes",
        "variant": "AES-128",
        "method": method,
        "attack_type": "integral",
        "kind": "integral-key-recovery",
        "objective": "key-recovery",
        "rounds": rounds,
        "distinguisher_rounds": 3,
        "total_rounds": FULL_ROUNDS,
        "active_byte": active_byte,
        "sets": sets,
        "data": 256 * sets,
        "data_log2": round(_log2(256 * sets), 4),
        "key_bits": 128,
        "block_bits": 128,
        "guessed_key_bytes": BLOCK_BYTES,
        "guessed_key_bits": 128,
        "time_ops": search_ops,
        "time_log2": round(_log2(search_ops), 4),
        "memory_log2": 8.0,
        "brute_force_log2": 128.0,
        "gain_bits": round(128.0 - _log2(search_ops), 4),
        "success_probability": 1.0,
        "operation_model": (
            "16 byte positions * 256 last-round key guesses * 256 texts * sets "
            "XOR/InvS-box balance checks; key-schedule inversion is negligible"
        ),
        "samples": len(ciphertext_sets[0]) if ciphertext_sets else 0,
        "per_byte_candidates": candidate_list,
        "ambiguous_positions": ambiguous_positions,
        "failed_positions": failed_positions,
        "combinations_tested": 0,
        "probability_log2": None,
        "model_boundary": (
            "Runnable reduced-round AES-128: 4 rounds = 3 full AES rounds + "
            "final AES round without MixColumns. Uses one active input byte "
            "(256 chosen plaintexts per set) and the classic 3-full-round "
            "Square/Integral balance property. This recovers the 16-byte "
            "last-round key and inverts the AES-128 key schedule. It does NOT "
            "break 5..10 round AES or full 10-round AES-128."
        ),
        "verification": {"ok": False, "message": "not recovered"},
        "verified": False,
    }

    if failed_positions:
        base_info.update({
            "status": "failed",
            "error": f"no key-byte candidate passed the balance filter at positions {failed_positions}",
            "solve_seconds": round(time.time() - t0, 4),
            "message": "balance filtering produced no candidate for some byte",
            "key_matched": False if provided_key else None,
        })
        return base_info

    combo_total = 1
    for cands in candidate_list:
        combo_total *= max(1, len(cands))
    if combo_total > int(max_combinations):
        base_info.update({
            "status": "ambiguous",
            "error": f"{combo_total} last-round key combinations exceed max_combinations={max_combinations}",
            "solve_seconds": round(time.time() - t0, 4),
            "message": "increase sets to narrow candidates",
            "key_matched": False if provided_key else None,
        })
        return base_info

    verified_key: Optional[bytes] = None
    verified_last_round_key: Optional[bytes] = None
    tested = 0
    for combo in itertools.product(*candidate_list):
        tested += 1
        last_round_key = bytes(combo)
        try:
            master = aes.invert_key_schedule_128(last_round_key, rounds)
        except Exception:
            continue
        # Independent check: re-encrypt the first plaintext of every set.
        ok = True
        for pts, cts in zip(plaintext_lists, ciphertext_sets):
            if aes.encrypt_block(pts[0], master, rounds) != cts[0]:
                ok = False
                break
        if ok and len(plaintext_lists[0]) >= 2:
            if aes.encrypt_block(plaintext_lists[0][1], master, rounds) != ciphertext_sets[0][1]:
                ok = False
        if ok:
            verified_key = master
            verified_last_round_key = last_round_key
            break

    if verified_key is None:
        base_info.update({
            "status": "failed",
            "error": "no surviving last-round key candidate re-encrypted consistently",
            "solve_seconds": round(time.time() - t0, 4),
            "combinations_tested": tested,
            "message": "key verification failed",
            "key_matched": False if provided_key else None,
        })
        return base_info

    first_pt = plaintext_lists[0][0]
    first_ct = ciphertext_sets[0][0]
    elapsed = round(time.time() - t0, 4)
    base_info.update({
        "status": "recovered",
        "last_round_key_hex": verified_last_round_key.hex(),
        "recovered_key_hex": verified_key.hex(),
        "master_key_hex": verified_key.hex(),
        "combinations_tested": tested,
        "key_matched": (verified_key == actual_key),
        "check_plaintext_hex": first_pt.hex(),
        "check_ciphertext_hex": first_ct.hex(),
        "solve_seconds": elapsed,
        "solve_seconds_unit": "seconds (Python implementation)",
        "message": (
            f"recovered all 16 last-round key bytes and the AES-128 master key for "
            f"{rounds}-round reduced AES ({256 * sets} chosen plaintexts)"
        ),
    })
    base_info["verification"] = verify_attack(base_info)
    base_info["verified"] = bool(base_info["verification"].get("ok"))
    return base_info


def verify_attack(result: Dict[str, Any]) -> Dict[str, Any]:
    """Independently verify a Square attack result by re-encryption and
    key-schedule consistency.  Does not trust the stored ``verified`` flag."""
    checks: Dict[str, bool] = {}
    messages: List[str] = []
    try:
        rounds = int(result.get("rounds", 0))
        if rounds != 4:
            return {"ok": False, "checks": {"rounds": False},
                    "message": "rounds outside supported 4-round Square boundary"}
        checks["rounds"] = True
        master_hex = str(result.get("recovered_key_hex") or result.get("master_key_hex") or "")
        last_hex = str(result.get("last_round_key_hex") or "")
        master = bytes.fromhex(master_hex)
        last_round_key = bytes.fromhex(last_hex)
        checks["key_lengths"] = len(master) == 16 and len(last_round_key) == 16
        derived_last = aes.expand_key_128(master, rounds)[-1]
        checks["key_schedule_consistent"] = derived_last == last_round_key
        pt_hex = str(result.get("check_plaintext_hex") or "")
        ct_hex = str(result.get("check_ciphertext_hex") or "")
        pt = bytes.fromhex(pt_hex)
        ct = bytes.fromhex(ct_hex)
        got = aes.encrypt_block(pt, master, rounds)
        checks["reencryption_matches"] = got == ct
        if not checks["reencryption_matches"]:
            messages.append(f"re-encryption mismatch: got {got.hex()} expected {ct.hex()}")
        if result.get("key_matched") is False:
            checks["key_matched"] = False
        else:
            checks["key_matched"] = True
        checks["round_boundary"] = rounds == 4
    except Exception as exc:
        return {"ok": False, "checks": checks, "message": f"verification exception: {exc}"}
    ok = all(checks.values())
    return {
        "ok": ok,
        "checks": checks,
        "message": "independent re-encryption and key-schedule check passed" if ok
                   else "; ".join(messages) or "one or more checks failed",
    }


LITERATURE_BEST_KNOWN: Dict[int, List[Dict[str, Any]]] = {
    4: [
        {
            "name": "Polytopic Sieving", "variant": "AES-128",
            "config": "3 chosen plaintexts", "data_log2": 1.585,
            "time_log2": 40.0, "memory_log2": 32.0,
            "time_units": "4-round AES encryptions", "source": "ePrint 2026/1865",
            "boundary": "single-key; full implementation by the author on a workstation; not reproduced locally",
        },
        {
            "name": "Polytopic Sieving", "variant": "AES-128",
            "config": "4 chosen plaintexts", "data_log2": 2.0,
            "time_log2": 34.0, "memory_log2": 24.0,
            "time_units": "4-round AES encryptions (<2^34 per abstract)", "source": "ePrint 2026/1865",
            "boundary": "single-key; not reproduced locally",
        },
    ],
    5: [
        {
            "name": "Mixture differential key recovery", "variant": "AES-128",
            "data_log2": 21.5, "time_log2": 21.5, "memory_log2": 21.5,
            "time_units": "encryptions / 128-bit blocks", "source": "Bar-On et al., CRYPTO 2018 (ePrint 2018/527)",
            "boundary": "2^21.5 recovers 24 key bits; full key <2^25; best known 5-round chosen-plaintext key recovery; not implemented locally",
        },
        {
            "name": "Polytopic Sieving", "variant": "AES-128",
            "config": "10 chosen plaintexts", "data_log2": 3.322,
            "time_log2": 62.0, "memory_log2": 41.0,
            "time_units": "5-round AES encryptions (table 2^62; text 2^61.7)", "source": "ePrint 2026/1865",
            "boundary": "low-data, high-time; not reproduced locally",
        },
        {
            "name": "Multiple-of-8 key recovery", "variant": "AES-128",
            "data_log2": 32.6, "time_log2": 32.6, "memory_log2": 31.0,
            "time_units": "5-round AES encryptions / 128-bit blocks", "source": "Shin et al., IEICE Trans. Fundamentals 2025/2026",
            "boundary": "recovers a 32-bit subkey with 50.5% success; first key recovery using multiple-of-8; not the best 5-round attack",
        },
        {
            "name": "Classical 5-round integral distinguisher boundary", "variant": "AES-128",
            "source": "Zeng-Tian, IET Information Security 2025 (DOI 10.1049/ise2/3447652)",
            "boundary": "proves no integral distinguisher for 5-round AES and higher under independent round keys; 4-round is tight for classical integral distinguishers",
        },
    ],
    6: [
        {
            "name": "Square + partial sums + FFT", "variant": "AES-128",
            "data_log2": 33.0, "time_log2": 46.4, "memory_log2": None,
            "time_units": "additions", "source": "Dunkelman et al., EUROCRYPT 2024 (ePrint 2023/1659)",
            "boundary": "best known 6-round attack; fully implemented experimentally by the authors, not reproduced locally",
        },
        {
            "name": "Mixture differential (extended distinguisher)", "variant": "AES-128",
            "data_log2": 22.88, "time_log2": 70.74, "memory_log2": None,
            "time_units": "6-round AES encryptions", "source": "Yang-Tian, Designs Codes and Cryptography 2026 (DOI 10.1007/s10623-026-01868-0)",
            "boundary": "also gives 7-round AES-192/256 attacks (2^23.25 CP, 2^137.36 enc); not reproduced locally",
        },
        {
            "name": "Improved boomerang (retracing + truncated)", "variant": "AES-128",
            "data_log2": 57.0, "time_log2": 61.0, "memory_log2": 33.0,
            "time_units": "encryptions / 128-bit blocks", "source": "Bariant et al., ePrint 2024/977",
            "boundary": "second-best 6-round attack after Square; not reproduced locally",
        },
        {
            "name": "Ciphertext-only truncated differential", "variant": "AES-128",
            "data_log2": 99.2, "time_log2": 113.4, "memory_log2": 106.4,
            "time_units": "additions (AES-128); AES-256 time 2^131 encryptions",
            "access_model": "ciphertext-only under ASCII-encoded English plaintext distribution",
            "source": "Kara-Balikci, ePrint 2026/1637",
            "boundary": "requires plaintext distribution assumption; not a generic ciphertext-only attack",
        },
    ],
    7: [
        {
            "name": "DS-MitM + cross-ratio", "variant": "AES-128",
            "data_log2": 97.0, "time_log2": 92.4, "memory_log2": 92.0,
            "time_units": "online 7-round AES encryptions (+2^88.3 table MAs online; offline 2^96.6 enc)",
            "source": "Bao et al., ePrint 2026/1549",
            "boundary": "improves online time/memory of the 7-round AES-128 DS-MitM over Derbez et al. 2013; not reproduced locally",
        },
        {
            "name": "Mobius bridge (preprint)", "variant": "AES-128",
            "data_log2": 105.0, "time_log2": 89.3, "memory_log2": None,
            "time_units": "7-round AES encryptions (range 2^89.3-2^91.4; rebalanced 2^96.3)",
            "source": "Nasr-Carlini, Anthropic technical report 2026-07-28 (not peer-reviewed)",
            "boundary": "data 2^105 dominates; full attack not run, only components tested; treat as candidate preprint",
        },
        {
            "name": "Impossible polytopic", "variant": "AES-192",
            "data_log2": 16.0, "time_log2": 176.0, "memory_log2": 152.39,
            "time_units": "encryptions / blocks", "source": "Jiao et al., ePrint 2026/1963",
            "boundary": "7/12 rounds; lowest data among known 7-round AES-192 single-key attacks; not reproduced locally",
        },
        {
            "name": "Mixture differential", "variant": "AES-192/256",
            "data_log2": 23.25, "time_log2": 137.36, "memory_log2": None,
            "time_units": "encryptions", "source": "Yang-Tian, DCC 2026",
            "boundary": "7-round AES-192 and AES-256; lower data/time than prior mixture-differential; not reproduced locally",
        },
        {
            "name": "Related-differential distinguisher", "variant": "AES-128",
            "data_log2": 125.6, "time_log2": 127.18, "memory_log2": 129.4,
            "time_units": "encryptions / blocks", "source": "Yan et al., ePrint 2026/1039 (ASIACRYPT 2026)",
            "boundary": "secret-key distinguisher only, not key recovery",
        },
        {
            "name": "Key-independent zero-difference distinguisher", "variant": "AES-128",
            "data_log2": 126.2, "time_log2": 126.2, "memory_log2": 126.2,
            "time_units": "encryptions / blocks", "source": "Shin et al., ePrint 2026/980 (ASIACRYPT 2026)",
            "boundary": "distinguisher only (77.8% success); not key recovery",
        },
    ],
    8: [
        {
            "name": "MITM (Demirci-Selcuk)", "variant": "AES-192/256",
            "data_log2": 107.0, "time_log2": 172.0, "memory_log2": 96.0,
            "time_units": "encryptions / blocks (AES-192 time 2^172; AES-256 time 2^196)",
            "source": "Derbez-Fouque-Jean, EUROCRYPT 2013 (ePrint 2012/477)",
            "boundary": "8-round AES-192/256 single-key; not practical",
        },
        {
            "name": "Impossible polytopic", "variant": "AES-256",
            "data_log2": 24.0, "time_log2": 232.0, "memory_log2": 241.04,
            "time_units": "encryptions / blocks", "source": "Jiao et al., ePrint 2026/1963",
            "boundary": "8-round AES-256 low-data variant; LC variant 2^32 CP / 2^195.20 time / 2^201.04 memory; not reproduced locally",
        },
    ],
    9: [
        {
            "name": "MITM (DS-MitM 5-round distinguisher + 4 recovery rounds)", "variant": "AES-256",
            "data_log2": 120.0, "time_log2": 203.0, "memory_log2": 203.0,
            "time_units": "encryptions / blocks", "source": "Derbez-Fouque-Jean, EUROCRYPT 2013 (ePrint 2012/477)",
            "boundary": "9/14 rounds single-key; not practical",
        },
        {
            "name": "MITM + key-dependent sieve", "variant": "AES-192",
            "data_log2": 121.0, "time_log2": 187.5, "memory_log2": 185.0,
            "time_units": "encryptions / blocks", "source": "Li-Jia-Wang, FSE 2014 (DOI 10.1007/978-3-662-46706-0_7)",
            "boundary": "9/12 rounds; start-from-round-3 variant 2^117 data / 2^182.4 time / 2^181 memory; streaming weak-key attacks cut memory by 2^8 (AES-192) / 2^32 (AES-256); not practical",
        },
    ],
    10: [
        {
            "name": "Biclique", "variant": "AES-128",
            "data_log2": 88.0, "time_log2": 126.18, "memory_log2": 8.0,
            "time_units": "encryptions / blocks", "source": "Bogdanov-Khovratovich-Rechberger, ePrint 2011/449",
            "boundary": "full 10/10 rounds; marginal speed-up over 2^128 brute force; not practical",
        },
        {
            "name": "Biclique (improved, unbalanced 2^16 x 2^8)", "variant": "AES-128",
            "data_log2": 72.0, "time_log2": 126.01, "memory_log2": None,
            "time_units": "encryptions / blocks", "source": "Tao-Wu, ACISP 2015 (DOI 10.1007/978-3-319-19962-7_3)",
            "boundary": "full 10/10 rounds; best published time with data below full codebook; still ~2 bit below 2^128 brute force and not practical",
        },
        {
            "name": "MITM (6-round distinguisher + 4 recovery rounds)", "variant": "AES-256",
            "data_log2": 105.0, "time_log2": 253.2, "memory_log2": 189.0,
            "time_units": "10-round AES-256 encryptions; memory in bytes", "source": "Lu-Zhou, Designs Codes and Cryptography 92:957-973 (2024)",
            "boundary": "10/14 rounds single-key; data 2^105 CP, memory 2^189 bytes, time 2^253.2; earlier Li-Jin 2016 needed data 2^111, memory ~2^217.4 bytes, time 2^253; not practical",
        },
    ],
    12: [
        {
            "name": "Biclique", "variant": "AES-192",
            "data_log2": 80.0, "time_log2": 189.74, "memory_log2": 8.0,
            "time_units": "encryptions / blocks", "source": "Bogdanov-Khovratovich-Rechberger, ePrint 2011/449",
            "boundary": "full 12/12 rounds; not practical",
        },
    ],
    14: [
        {
            "name": "Biclique", "variant": "AES-256",
            "data_log2": 40.0, "time_log2": 254.42, "memory_log2": 8.0,
            "time_units": "encryptions / blocks", "source": "Bogdanov-Khovratovich-Rechberger, ePrint 2011/449",
            "boundary": "full 14/14 rounds; not practical",
        },
    ],
}


def plan(rounds: int = 4, variant: str = "AES-128") -> Dict[str, Any]:
    """Transparent complexity/boundary description and latest literature landscape."""
    rounds = int(rounds)
    variant = _normalize_variant(variant)
    literature = [dict(item) for item in LITERATURE_BEST_KNOWN.get(rounds, [])]
    if variant == "AES-128" and rounds == 4:
        return {
            "cipher": "aes",
            "variant": variant,
            "method": "integral",
            "rounds": rounds,
            "status": "implemented",
            "engine": "square-integral",
            "distinguisher_rounds": 3,
            "data": 256 * 3,
            "data_log2": round(_log2(256 * 3), 4),
            "time_ops_default_sets3": BLOCK_BYTES * 256 * 256 * 3,
            "time_log2": round(_log2(BLOCK_BYTES * 256 * 256 * 3), 4),
            "model_boundary": (
                "Runnable Square integral key recovery for 4-round AES-128 "
                "(3 full rounds + final round without MixColumns); not full 10-round AES."
            ),
            "literature_best_known": literature,
            "latest_literature_note": (
                "Polytopic Sieving (ePrint 2026/1865) lowers data to 3-4 chosen plaintexts "
                "at 2^34-2^40 time; the platform's Square attack remains the practical-time "
                "baseline (768 CP, 2^21.6 balance checks). For 9-10 round black-box benchmarks "
                "see `aes_attack(mode='plan', rounds=9/10)` and the 10-round single-bit fault DFA "
                "(mode='fault', explicit fault model only). Neither is a black-box full AES break."
            ),
        }
    return {
        "cipher": "aes",
        "variant": variant,
        "method": "integral",
        "rounds": rounds,
        "status": "not_implemented",
        "engine": "none",
        "model_boundary": (
            f"Runnable platform key recovery is implemented only for 4-round AES-128 "
            f"Square (3 full rounds + final round without MixColumns); requested {variant} "
            f"{rounds} rounds is not implemented and is literature-only/planning. "
            "Rounds 1..3 of AES-128 have a degenerate balance filter; 5+ rounds need "
            "partial-sum/FFT, mixture differential, impossible polytopic, MITM or related-key "
            "models depending on the target; full AES-128 is not broken."
        ),
        "literature_best_known": literature,
        "known_full_round_reference": {
            "variant": "AES-128",
            "attack_type": "biclique",
            "rounds_broken": 10,
            "time_log2": 126.18,
            "data_log2": 88.0,
            "source_slug": "eprint-2011-449",
            "note": "Bogdanov-Khovratovich-Rechberger 2011; marginal speed-up over 2^128 brute force, not practical.",
        },
    }


def to_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# AES Square/Integral 攻击结果",
        "",
        f"- 算法/变体：`{result.get('cipher')}` / `{result.get('variant')}`",
        f"- 方法/引擎：`{result.get('method')}` / pure-Python AES-128",
        f"- 状态：**{result.get('status')}**（verified={result.get('verified')}）",
        f"- 轮数边界：{result.get('rounds')}/{result.get('total_rounds')} 轮",
        f"- 区分器轮数：{result.get('distinguisher_rounds')} 轮（1 个活跃字节，256 明文/集合）",
        f"- 数据复杂度：{result.get('data')} 个选择明文（2^{result.get('data_log2')}），sets={result.get('sets')}",
        f"- 时间模型：{result.get('time_ops')} 次平衡检查（2^{result.get('time_log2')}），实际用时 {result.get('solve_seconds')}s",
        f"- 恢复的主密钥：`{result.get('recovered_key_hex')}`",
        f"- 恢复的末轮密钥：`{result.get('last_round_key_hex')}`",
        f"- 独立复核：`{json.dumps(result.get('verification'), ensure_ascii=False)}`",
        "",
        "## 模型边界与说明",
        "",
        f"- {result.get('model_boundary')}",
        f"- {result.get('message')}",
        "- 该攻击只针对 reduced-round AES-128；不能外推为对 10 轮完整 AES-128 的破解。",
        "- 知识库中的完整 10 轮 AES-128 最佳已知单密钥攻击为 biclique（时间 2^126.18，ePrint 2011/449），并非实用破解。",
        "",
    ]
    return "\n".join(lines)
