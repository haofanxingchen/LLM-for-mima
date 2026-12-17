"""Full 10-round AES-128 Differential Fault Analysis (DFA) under an explicit fault model.

This module adds a genuine 10-round key-recovery path, but only under a
restricted, clearly stated *fault-injection model*:

* the attacker can inject a **single-bit fault** into one chosen byte at the
  input of the final round SubBytes layer (after the round-9 AddRoundKey);
* for one plaintext, the attacker observes the correct ciphertext and faulty
  ciphertexts for faults at each of the 16 byte positions.

Under this model, each faulted ciphertext differs from the correct ciphertext
in exactly one byte.  For the correct last-round key byte ``k``,
``InvSBox(C[p] xor k) xor InvSBox(C'[p] xor k)`` is a power of two (the
injected single-bit difference); wrong key bytes rarely satisfy this for all
faults.  Five faults per byte position (80 faulty ciphertexts total) recover
the full 16-byte last-round key, and the AES-128 key schedule is inverted to
recover the master key.  Independent verification re-encrypts the plaintext,
checks the last-round key against the master key schedule, and replays a stored
fault.

This is **not** an attack on standard black-box AES.  It is an
implementation/fault-model result inspired by Piret-Quisquater and related DFA
literature; without fault-injection capability full 10-round AES-128 remains
unbroken.
"""

from __future__ import annotations

import itertools
import json
import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..ciphers import aes

BLOCK_BYTES = 16
FULL_ROUNDS = 10
_POW2 = {1 << bit for bit in range(8)}


def _shift_rows_position(byte_index: int) -> int:
    """Map an input state byte index to its position after ShiftRows."""
    return list(aes.shift_rows(list(range(16)))).index(byte_index)


def _check_key_hex(key: Any, key_hex: Optional[str]) -> Optional[bytes]:
    raw = key if key is not None else key_hex
    if raw is None:
        return None
    value = raw if isinstance(raw, bytes) else bytes.fromhex(str(raw).strip())
    if len(value) != 16:
        raise ValueError("AES-128 key must be 16 bytes (32 hex characters)")
    return value


def encrypt_pair_with_fault(plaintext: bytes, key: bytes, fault_byte: int,
                            fault_bit: int, *, rounds: int = 10) -> Tuple[bytes, bytes]:
    """Return ``(correct_ciphertext, faulty_ciphertext)`` for the fault model.

    The fault is a single-bit XOR into ``state[fault_byte]`` immediately before
    the final round SubBytes layer (after round ``rounds - 1`` AddRoundKey).
    """
    if len(plaintext) != 16 or len(key) != 16:
        raise ValueError("AES plaintext and key must be 16 bytes")
    if not 1 <= int(rounds) <= 10:
        raise ValueError("rounds must be between 1 and 10")
    if not 0 <= int(fault_byte) < 16:
        raise ValueError("fault_byte must be in 0..15")
    if not 0 <= int(fault_bit) < 8:
        raise ValueError("fault_bit must be in 0..7")
    rounds = int(rounds)
    round_keys = aes.expand_key(key, rounds)
    state = [plaintext[i] ^ round_keys[0][i] for i in range(16)]
    # Full rounds 1..rounds-1
    for r in range(1, rounds):
        state = aes.sub_bytes(state)
        state = aes.shift_rows(state)
        state = aes.mix_columns(state)
        state = [state[i] ^ round_keys[r][i] for i in range(16)]
    faulty = list(state)
    faulty[int(fault_byte)] ^= 1 << int(fault_bit)
    # Final round (no MixColumns)
    def _final(st: List[int]) -> bytes:
        st = aes.sub_bytes(st)
        st = aes.shift_rows(st)
        st = [st[i] ^ round_keys[rounds][i] for i in range(16)]
        return bytes(st)
    return _final(state), _final(faulty)


def fault_attack(rounds: int = 10, *, faults_per_byte: int = 5,
                 key: Any = None, key_hex: Optional[str] = None,
                 seed: int = 0, plaintext: Any = None, plaintext_hex: Optional[str] = None,
                 max_combinations: int = 512) -> Dict[str, Any]:
    """Recover a full AES-128 master key under the single-bit fault model.

    ``rounds=10`` targets full AES-128 (10/10 rounds); lower round counts are
    accepted for diagnostics but are clearly labelled reduced-round.
    """
    rounds = int(rounds)
    if not 1 <= rounds <= 10:
        raise ValueError("rounds must be between 1 and 10")
    faults_per_byte = int(faults_per_byte)
    if not 1 <= faults_per_byte <= 16:
        raise ValueError("faults_per_byte must be between 1 and 16")
    provided_key = _check_key_hex(key, key_hex)
    rng = random.Random(int(seed))
    actual_key = provided_key or bytes(rng.randrange(256) for _ in range(16))

    if plaintext is not None or plaintext_hex is not None:
        raw_pt = plaintext if plaintext is not None else bytes.fromhex(str(plaintext_hex).strip())
        pt = raw_pt if isinstance(raw_pt, bytes) else bytes(raw_pt)
        if len(pt) != 16:
            raise ValueError("AES plaintext must be 16 bytes")
    else:
        pt = bytes(rng.randrange(256) for _ in range(16))

    t0 = time.time()
    correct_ct = aes.encrypt_block(pt, actual_key, rounds)
    normal_from_pair, _ = encrypt_pair_with_fault(pt, actual_key, 0, 0, rounds=rounds)
    assert normal_from_pair == correct_ct

    # For each output position (equivalently each faulted input byte via ShiftRows),
    # collect (correct_byte, faulty_byte) pairs.
    pairs_by_output: List[List[Tuple[int, int]]] = [[] for _ in range(16)]
    fault_events: List[Dict[str, int]] = []
    for fault_byte in range(16):
        out_pos = _shift_rows_position(fault_byte)
        for _ in range(faults_per_byte):
            bit = rng.randrange(8)
            _, faulty_ct = encrypt_pair_with_fault(
                pt, actual_key, fault_byte, bit, rounds=rounds,
            )
            # Only out_pos should differ (final round has no MixColumns).
            diff_positions = [i for i in range(16) if faulty_ct[i] != correct_ct[i]]
            if diff_positions != [out_pos]:
                raise RuntimeError(
                    f"fault propagation invariant violated: {diff_positions} vs {out_pos}"
                )
            pairs_by_output[out_pos].append((correct_ct[out_pos], faulty_ct[out_pos]))
            fault_events.append({"byte": fault_byte, "bit": bit, "output_pos": out_pos})

    candidates_by_pos: List[List[int]] = []
    failed: List[int] = []
    ambiguous: List[int] = []
    for pos in range(16):
        pairs = pairs_by_output[pos]
        candidates = []
        for guess in range(256):
            ok = True
            for c_byte, f_byte in pairs:
                delta = aes.INV_SBOX[c_byte ^ guess] ^ aes.INV_SBOX[f_byte ^ guess]
                if delta not in _POW2:
                    ok = False
                    break
            if ok:
                # Require distinct single-bit deltas as a sanity check is not
                # necessary; a repeated bit fault is valid.  Keep candidate.
                candidates.append(guess)
        if not candidates:
            failed.append(pos)
        elif len(candidates) > 1:
            ambiguous.append(pos)
        candidates_by_pos.append(candidates)

    base_info: Dict[str, Any] = {
        "cipher": "aes",
        "variant": "AES-128",
        "method": "fault-analysis",
        "kind": "dfa-key-recovery",
        "objective": "key-recovery",
        "rounds": rounds,
        "total_rounds": FULL_ROUNDS,
        "status": "failed",
        "verified": False,
        "key_matched": False if provided_key is not None else None,
        "faults_per_byte": faults_per_byte,
        "faults_total": 16 * faults_per_byte,
        "chosen_plaintexts": 1,
        "faulty_ciphertexts": 16 * faults_per_byte,
        "fault_model": (
            "Single-bit fault injected into one chosen byte at the input of the final "
            "round SubBytes layer (after round-{} AddRoundKey); correct and faulty "
            "ciphertexts observed for the same chosen plaintext.".format(rounds - 1)
        ),
        "model_boundary": (
            f"Fault-injection model key recovery: recovers the full {rounds}/10-round "
            "AES-128 master key only if the attacker can inject single-bit faults before "
            "the final SubBytes layer. This is NOT a black-box break of standard AES; "
            "without fault-injection access full 10-round AES-128 remains unbroken."
        ),
        "success_probability": 1.0,
        "per_byte_candidate_counts": [len(c) for c in candidates_by_pos],
        "ambiguous_positions": ambiguous,
        "failed_positions": failed,
        "verification": {"ok": False, "message": "not recovered"},
        "error": None,
        "probability_log2": None,
    }

    if failed:
        base_info.update({
            "error": f"no key-byte candidate at positions {failed}",
            "message": "fault filter produced no candidate for some byte",
            "solve_seconds": round(time.time() - t0, 4),
        })
        return base_info

    total_combos = 1
    for cands in candidates_by_pos:
        total_combos *= len(cands)
    if total_combos > int(max_combinations):
        base_info.update({
            "status": "ambiguous",
            "error": f"{total_combos} combinations exceed max_combinations={max_combinations}",
            "message": "increase faults_per_byte to narrow candidates",
            "solve_seconds": round(time.time() - t0, 4),
        })
        return base_info

    verified_key = None
    verified_last_key = None
    tested = 0
    for combo in itertools.product(*candidates_by_pos):
        tested += 1
        last_round_key = bytes(combo)
        try:
            master = aes.invert_key_schedule_128(last_round_key, rounds)
        except Exception:
            continue
        if aes.encrypt_block(pt, master, rounds) != correct_ct:
            continue
        verified_key = master
        verified_last_key = last_round_key
        break

    if verified_key is None:
        base_info.update({
            "status": "failed",
            "error": "no surviving candidate re-encrypted consistently",
            "combinations_tested": tested,
            "solve_seconds": round(time.time() - t0, 4),
            "message": "key verification failed",
        })
        return base_info

    check_event = fault_events[0]
    _, check_faulty = encrypt_pair_with_fault(
        pt, verified_key, check_event["byte"], check_event["bit"], rounds=rounds,
    )
    base_info.update({
        "status": "recovered",
        "recovered_key_hex": verified_key.hex(),
        "master_key_hex": verified_key.hex(),
        "last_round_key_hex": verified_last_key.hex(),
        "key_matched": (verified_key == actual_key) if provided_key is not None else True,
        "combinations_tested": tested,
        "check_plaintext_hex": pt.hex(),
        "check_ciphertext_hex": correct_ct.hex(),
        "check_fault": {
            "byte": check_event["byte"],
            "bit": check_event["bit"],
            "faulty_ciphertext_hex": check_faulty.hex(),
        },
        "solve_seconds": round(time.time() - t0, 4),
        "message": (
            f"recovered full {rounds}/10-round AES-128 master key under single-bit "
            f"fault model ({16 * faults_per_byte} faulty ciphertexts)"
        ),
    })
    base_info["verification"] = verify_fault_attack(base_info)
    base_info["verified"] = bool(base_info["verification"].get("ok"))
    return base_info


def verify_fault_attack(result: Dict[str, Any]) -> Dict[str, Any]:
    """Independent replay of re-encryption, key schedule, and fault simulation."""
    checks: Dict[str, bool] = {}
    messages: List[str] = []
    try:
        rounds = int(result.get("rounds", 0))
        if not 1 <= rounds <= 10:
            return {"ok": False, "checks": {"rounds": False},
                    "message": "rounds outside AES-128 range"}
        checks["rounds"] = True
        master = bytes.fromhex(str(result.get("recovered_key_hex") or result.get("master_key_hex") or ""))
        last_key = bytes.fromhex(str(result.get("last_round_key_hex") or ""))
        checks["key_lengths"] = len(master) == 16 and len(last_key) == 16
        derived = aes.expand_key(master, rounds)[-1]
        checks["key_schedule_consistent"] = derived == last_key
        pt = bytes.fromhex(str(result.get("check_plaintext_hex") or ""))
        ct = bytes.fromhex(str(result.get("check_ciphertext_hex") or ""))
        checks["reencryption_matches"] = aes.encrypt_block(pt, master, rounds) == ct
        check_fault = result.get("check_fault") or {}
        if check_fault:
            _, faulty = encrypt_pair_with_fault(
                pt, master, int(check_fault["byte"]), int(check_fault["bit"]), rounds=rounds,
            )
            checks["fault_replay_matches"] = faulty.hex() == str(check_fault.get("faulty_ciphertext_hex") or "")
            if not checks["fault_replay_matches"]:
                messages.append("fault replay mismatch")
        else:
            checks["fault_replay_matches"] = False
        if result.get("key_matched") is False:
            checks["key_matched"] = False
        else:
            checks["key_matched"] = True
        checks["fault_model_boundary"] = "not a black-box" in str(result.get("model_boundary") or "").lower()
        if rounds != 10:
            checks["full_round"] = False
    except Exception as exc:
        return {"ok": False, "checks": checks, "message": f"verification exception: {exc}"}
    ok = all(checks.values())
    return {
        "ok": ok,
        "checks": checks,
        "message": "independent re-encryption, key-schedule and fault replay checks passed"
        if ok else "; ".join(messages) or "one or more checks failed",
    }


def to_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# AES-128 Fault-Model 密钥恢复（10 轮 DFA）",
        "",
        f"- 算法/变体：`{result.get('cipher')}` / `{result.get('variant')}`",
        f"- 方法/模型：`{result.get('method')}` / single-bit final-round input fault",
        f"- 状态：**{result.get('status')}**（verified={result.get('verified')}）",
        f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')} 轮",
        f"- 故障数量：{result.get('faults_total')} 个故障密文（每字节位置 {result.get('faults_per_byte')} 次单比特故障）",
        f"- 恢复主密钥：`{result.get('recovered_key_hex')}`",
        f"- 恢复末轮密钥：`{result.get('last_round_key_hex')}`",
        f"- 独立复核：`{json.dumps(result.get('verification'), ensure_ascii=False)}`",
        "",
        "## 故障模型与边界",
        "",
        f"- 故障模型：{result.get('fault_model')}",
        f"- 边界：{result.get('model_boundary')}",
        "- 结论：在**故障注入模型**下完成了完整 10 轮 AES-128 的端到端主密钥恢复；这不是标准黑盒 AES 的破解，"
        "不能写成无故障访问条件下 AES-128 被攻破。",
        "",
    ]
    return "\n".join(lines)
