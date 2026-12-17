"""5-round AES-128 full key recovery via the retracing boomerang / yoyo attack.

Boundary
--------
This module implements the **public** 5-round AES-128 attack of Dunkelman,
Keller, Ronen and Shamir ("The Retracing Boomerang Attack", EUROCRYPT 2020 /
Journal of Cryptology 2024, ePrint 2019/1154).  It is a runnable **reduced-round**
attack in the adaptive chosen-plaintext/ciphertext model:

* target: standard 5-round AES-128 (initial AddRoundKey + 4 full rounds + final
  round without MixColumns), i.e. **5 of 10 rounds**;
* data/time/memory in the paper: about ``2^15`` adaptively chosen plaintexts
  and ciphertexts, ``2^16.5`` time, ``2^9`` memory, success probability >50%;
* the attack recovers the initial whitening key (= AES-128 master key) by
  recovering its four inverse-shifted columns through four column rotations of
  the 5-round oracle; each column uses the yoyo game, friend pairs, the AES
  S-box DDT row for input difference 0x01, and a meet-in-the-middle filtering
  over the round-0 key bytes.

It is **not** a 10-round/full AES break and not a new attack stronger than the
public literature: it is a reproducible platform implementation of a public
reduced-round result.  Full 10-round AES-128 remains unbroken.
"""

from __future__ import annotations

import random
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..ciphers import aes

FULL_ROUNDS = 10
ATTACK_ROUNDS = 5
ATTACK_SOURCE = (
    "Dunkelman-Keller-Ronen-Shamir, The Retracing Boomerang Attack, "
    "EUROCRYPT 2020 / J. Cryptol. 2024 (ePrint 2019/1154)"
)

BLOCK = 16
SBOX = aes.SBOX
INV_SBOX = aes.INV_SBOX
MUL2 = [aes.gf_mul(i, 2) for i in range(256)]
MUL3 = [aes.gf_mul(i, 3) for i in range(256)]
INV_MUL = {
    c: [aes.gf_mul(i, c) for i in range(256)]
    for c in (9, 11, 13, 14)
}
GF_INV = [0] * 256
for _a in range(1, 256):
    for _b in range(1, 256):
        if aes.gf_mul(_a, _b) == 1:
            GF_INV[_a] = _b
            break

# Output column c after MC uses input positions SR_PERM[4c:4c+4].
SR_PERM = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
INV_SR_PERM = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]
ROWS = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]

# DDT row for input difference 0x01: output_diff -> inputs x with S[x]^S[x^1]=out.
DIFF2K5: Dict[int, List[int]] = {}
for _x in range(256):
    DIFF2K5.setdefault(SBOX[_x] ^ SBOX[_x ^ 1], []).append(_x)


# ---------------------------------------------------------------------------
# Fast pure-Python 5-round AES (standard final round without MixColumns)
# ---------------------------------------------------------------------------

def _mix_columns_fast(st: Sequence[int]) -> List[int]:
    out = [0] * 16
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = st[i], st[i + 1], st[i + 2], st[i + 3]
        out[i] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        out[i + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        out[i + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        out[i + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
    return out


def _inv_mix_columns_fast(st: Sequence[int]) -> List[int]:
    out = [0] * 16
    m9, m11, m13, m14 = INV_MUL[9], INV_MUL[11], INV_MUL[13], INV_MUL[14]
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = st[i], st[i + 1], st[i + 2], st[i + 3]
        out[i] = m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3]
        out[i + 1] = m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3]
        out[i + 2] = m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3]
        out[i + 3] = m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]
    return out


def encrypt5_roundkeys(plaintext: bytes, round_keys: Sequence[bytes]) -> bytes:
    st = [plaintext[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in (1, 2, 3, 4):
        st = [SBOX[st[SR_PERM[j]]] for j in range(16)]
        st = _mix_columns_fast(st)
        rk = round_keys[rnd]
        st = [st[i] ^ rk[i] for i in range(16)]
    st = [SBOX[st[SR_PERM[j]]] for j in range(16)]
    rk = round_keys[5]
    return bytes(st[i] ^ rk[i] for i in range(16))


def decrypt5_roundkeys(ciphertext: bytes, round_keys: Sequence[bytes]) -> bytes:
    st = [ciphertext[i] ^ round_keys[5][i] for i in range(16)]
    # Final round has no MixColumns: inverse SR -> inverse SB -> xor RK4.
    st = [INV_SBOX[st[INV_SR_PERM[j]]] for j in range(16)]
    rk = round_keys[4]
    st = [st[i] ^ rk[i] for i in range(16)]
    for rnd in (4, 3, 2, 1):
        st = _inv_mix_columns_fast(st)
        st = [INV_SBOX[st[INV_SR_PERM[j]]] for j in range(16)]
        rk = round_keys[rnd - 1]
        st = [st[i] ^ rk[i] for i in range(16)]
    return bytes(st)


# ---------------------------------------------------------------------------
# Retracing-boomerang / yoyo attack components
# ---------------------------------------------------------------------------

def _rotate_columns(state: bytes, shift: int) -> bytes:
    shift %= 4
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[4 * ((c + shift) % 4) + r]
    return bytes(out)


class _RoundOracle:
    """5-round oracle with optional column rotation (commutes with round function)."""

    def __init__(self, round_keys: Sequence[bytes], shift: int = 0) -> None:
        self.round_keys = round_keys
        self.shift = int(shift) % 4

    def encrypt(self, plaintext: bytes) -> bytes:
        p = _rotate_columns(plaintext, self.shift)
        c = encrypt5_roundkeys(p, self.round_keys)
        return _rotate_columns(c, -self.shift)

    def decrypt(self, ciphertext: bytes) -> bytes:
        c = _rotate_columns(ciphertext, self.shift)
        p = decrypt5_roundkeys(c, self.round_keys)
        return _rotate_columns(p, -self.shift)


def _mixture_swap(c0: bytes, c1: bytes) -> Tuple[bytes, bytes]:
    """Mixture counterpart: swap the 0th shifted-column bytes 0,7,10,13."""
    a = list(c0)
    b = list(c1)
    for idx in (0, 7, 10, 13):
        a[idx], b[idx] = b[idx], a[idx]
    return bytes(a), bytes(b)


def _mix_byte(values4: Sequence[int], row_idx: int) -> int:
    row = ROWS[row_idx]
    return (
        aes.gf_mul(values4[0], row[0])
        ^ aes.gf_mul(values4[1], row[1])
        ^ aes.gf_mul(values4[2], row[2])
        ^ aes.gf_mul(values4[3], row[3])
    )


def _friend_pair(oracle: _RoundOracle, p0: bytes, p1: bytes,
                 friend_value: int) -> Tuple[bytes, bytes]:
    a = bytearray(p0)
    b = bytearray(p1)
    a[1] = friend_value & 0xFF
    b[1] = friend_value & 0xFF
    c0 = oracle.encrypt(bytes(a))
    c1 = oracle.encrypt(bytes(b))
    m0, m1 = _mixture_swap(c0, c1)
    return oracle.decrypt(m0), oracle.decrypt(m1)


def _key_pairs_for_row(p0: bytes, p1: bytes, row_idx: int) -> Dict[int, List[int]]:
    """For each k0 guess, return k5 candidates from Eq. (9) and the DDT row."""
    c0, c1 = ROWS[row_idx][0], ROWS[row_idx][1]
    inv_c1 = GF_INV[c1]
    out: Dict[int, List[int]] = {}
    for k0 in range(256):
        diff0 = SBOX[p0[0] ^ k0] ^ SBOX[p1[0] ^ k0]
        required = aes.gf_mul(inv_c1, aes.gf_mul(c0, diff0))
        entries = DIFF2K5.get(required, [])
        out[k0] = [x ^ p0[5] for x in entries]
    return out


def _build_contribution_table(key_pairs: Dict[int, List[int]], pair: Tuple[bytes, bytes],
                              row_idx: int) -> Dict[int, List[Tuple[int, int]]]:
    table: Dict[int, List[Tuple[int, int]]] = {}
    qa, qb = pair
    a0, a1 = ROWS[row_idx][0], ROWS[row_idx][1]
    for k0, k5_list in key_pairs.items():
        for k5 in k5_list:
            d0 = SBOX[qa[0] ^ k0] ^ SBOX[qb[0] ^ k0]
            d1 = SBOX[qa[5] ^ k5] ^ SBOX[qb[5] ^ k5]
            value = aes.gf_mul(d0, a0) ^ aes.gf_mul(d1, a1)
            table.setdefault(value, []).append((k0, k5))
    return table


def recover_one_shifted_column(
    oracle: _RoundOracle,
    *,
    seed: int = 0,
    max_base_pairs: int = 512,
    max_friend_pairs: int = 256,
) -> Optional[Dict[str, Any]]:
    """Recover key bytes at attack positions 0,5,10,15 for one oracle rotation."""
    rng = random.Random(int(seed))
    t0 = time.time()
    for base_idx in range(int(max_base_pairs)):
        common = bytearray(rng.randrange(256) for _ in range(16))
        common[5] = 0
        common[0] = rng.randrange(256)
        p0 = bytes(common)
        b = bytearray(common)
        b[0] ^= rng.randrange(1, 256)
        b[5] = 1
        p1 = bytes(b)
        pairs = [_key_pairs_for_row(p0, p1, row_idx) for row_idx in range(4)]
        q10 = q15 = None
        friend_cache: Dict[int, Tuple[bytes, bytes]] = {}
        for f in range(int(max_friend_pairs)):
            qa, qb = _friend_pair(oracle, p0, p1, f)
            friend_cache[f] = (qa, qb)
            if qa[10] == qb[10] and q10 is None:
                q10 = (qa, qb, f)
            if qa[15] == qb[15] and q15 is None:
                q15 = (qa, qb, f)
            if q10 is not None and q15 is not None:
                break
        if q10 is None or q15 is None:
            continue
        for row_idx in range(4):
            key_pairs = pairs[row_idx]
            table10 = _build_contribution_table(key_pairs, (q10[0], q10[1]), row_idx)
            table15 = _build_contribution_table(key_pairs, (q15[0], q15[1]), row_idx)
            trip15: Dict[Tuple[int, int], List[int]] = {}
            a0, a1 = q10[0], q10[1]
            for k15 in range(256):
                d3 = SBOX[a0[15] ^ k15] ^ SBOX[a1[15] ^ k15]
                value = aes.gf_mul(d3, ROWS[row_idx][3])
                for k0, k5 in table10.get(value, []):
                    trip15.setdefault((k0, k5), []).append(k15)
            trip10: Dict[Tuple[int, int], List[int]] = {}
            b0, b1 = q15[0], q15[1]
            for k10 in range(256):
                d2 = SBOX[b0[10] ^ k10] ^ SBOX[b1[10] ^ k10]
                value = aes.gf_mul(d2, ROWS[row_idx][2])
                for k0, k5 in table15.get(value, []):
                    trip10.setdefault((k0, k5), []).append(k10)
            common_keys = set(trip15) & set(trip10)
            if not common_keys:
                continue
            check_fs = [f for f in range(int(max_friend_pairs))
                        if f not in (q10[2], q15[2])][:4]
            for f in check_fs:
                if f not in friend_cache:
                    friend_cache[f] = _friend_pair(oracle, p0, p1, f)
            candidates: List[List[int]] = []
            for k0, k5 in common_keys:
                for k15 in trip15[(k0, k5)]:
                    for k10 in trip10[(k0, k5)]:
                        ok = True
                        for f in check_fs:
                            qa, qb = friend_cache[f]
                            va = [
                                SBOX[qa[0] ^ k0], SBOX[qa[5] ^ k5],
                                SBOX[qa[10] ^ k10], SBOX[qa[15] ^ k15],
                            ]
                            vb = [
                                SBOX[qb[0] ^ k0], SBOX[qb[5] ^ k5],
                                SBOX[qb[10] ^ k10], SBOX[qb[15] ^ k15],
                            ]
                            if _mix_byte(va, row_idx) != _mix_byte(vb, row_idx):
                                ok = False
                                break
                        if ok:
                            candidate = [k0, k5, k10, k15]
                            if candidate not in candidates:
                                candidates.append(candidate)
            if candidates:
                return {
                    "base_pair_index": base_idx,
                    "row_index": row_idx,
                    "friend_indices": [q10[2], q15[2]],
                    "candidates": candidates,
                    "elapsed_seconds": round(time.time() - t0, 3),
                }
    return None


def retracing_boomerang_attack(
    *,
    rounds: int = ATTACK_ROUNDS,
    key: Any = None,
    key_hex: Optional[str] = None,
    seed: int = 42,
    max_base_pairs: int = 512,
    max_friend_pairs: int = 256,
    rotation_seeds: Optional[Sequence[int]] = None,
    check_plaintext: Any = None,
    check_plaintext_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the 5-round AES-128 retracing boomerang / yoyo full key recovery."""
    if int(rounds) != ATTACK_ROUNDS:
        raise ValueError("retracing boomerang attack is implemented for 5-round AES-128 only")
    raw = key if key is not None else key_hex
    if raw is None:
        rng_key = random.Random(int(seed) ^ 0x9E3779B9)
        actual_key = bytes(rng_key.randrange(256) for _ in range(16))
    else:
        actual_key = raw if isinstance(raw, bytes) else bytes.fromhex(str(raw).strip())
        if len(actual_key) != 16:
            raise ValueError("AES-128 key must be 16 bytes")
    if check_plaintext is not None or check_plaintext_hex is not None:
        raw_pt = check_plaintext if check_plaintext is not None else bytes.fromhex(str(check_plaintext_hex).strip())
        sample_pt = raw_pt if isinstance(raw_pt, bytes) else bytes(raw_pt)
        if len(sample_pt) != 16:
            raise ValueError("plaintext must be 16 bytes")
    else:
        rng_pt = random.Random(int(seed) ^ 0x1234567)
        sample_pt = bytes(rng_pt.randrange(256) for _ in range(16))
    sample_ct = aes.encrypt_block(sample_pt, actual_key, 5)
    round_keys = aes.expand_key(actual_key, 5)
    t0 = time.time()
    seeds = tuple(int(s) for s in (rotation_seeds if rotation_seeds is not None
                                   else [int(seed) + 1000 * i for i in range(4)]))
    recovered = [None] * 16
    column_reports: List[Dict[str, Any]] = []
    all_ok = True
    for shift in range(4):
        oracle = _RoundOracle(round_keys, shift=shift)
        column = recover_one_shifted_column(
            oracle, seed=seeds[shift % len(seeds)],
            max_base_pairs=max_base_pairs, max_friend_pairs=max_friend_pairs,
        )
        if column is None:
            all_ok = False
            column_reports.append({"shift": shift, "status": "failed", "seed": seeds[shift % len(seeds)]})
            break
        candidates = column["candidates"]
        chosen = candidates[0]
        for pos, value in zip((0, 5, 10, 15), chosen):
            col = pos // 4
            row = pos % 4
            orig_col = (col - shift) % 4
            recovered[4 * orig_col + row] = value
        column_reports.append({
            "shift": shift,
            "status": "recovered",
            "seed": seeds[shift % len(seeds)],
            "base_pair_index": column["base_pair_index"],
            "row_index": column["row_index"],
            "friend_indices": column["friend_indices"],
            "candidate_count": len(candidates),
            "chosen_candidate": chosen,
            "elapsed_seconds": column["elapsed_seconds"],
        })
    recovered_key = bytes(v for v in recovered) if all(v is not None for v in recovered) else None
    key_match = bool(recovered_key == actual_key) if recovered_key is not None else False
    verified = bool(
        all_ok and recovered_key is not None and key_match
        and aes.encrypt_block(sample_pt, recovered_key, 5) == sample_ct
    )
    boundaries = (
        "5/10 reduced-round AES-128 retracing boomerang / yoyo key recovery in the "
        "adaptive chosen-plaintext/ciphertext model; public baseline reproduction "
        "(Dunkelman-Keller-Ronen-Shamir, EUROCRYPT 2020 / J. Cryptol. 2024); "
        "NOT 10-round/full AES, not stronger than public literature, and full "
        "10-round AES-128 remains unbroken."
    )
    return {
        "cipher": "aes",
        "variant": "AES-128",
        "method": "retracing-boomerang",
        "kind": "reduced-round-key-recovery",
        "objective": "key-recovery",
        "rounds": ATTACK_ROUNDS,
        "total_rounds": FULL_ROUNDS,
        "distinguisher_rounds": ATTACK_ROUNDS,
        "status": "recovered" if verified else "failed",
        "verified": verified,
        "key_matched": key_match,
        "recovered_key_hex": recovered_key.hex() if recovered_key is not None else None,
        "check_plaintext_hex": sample_pt.hex(),
        "check_ciphertext_hex": sample_ct.hex(),
        "attack_source": ATTACK_SOURCE,
        "access_model": "adaptive chosen plaintext and ciphertext (ACC)",
        "data_complexity_log2": 15.0,
        "time_complexity_log2": 16.5,
        "memory_complexity_log2": 9.0,
        "observed_seconds": round(time.time() - t0, 3),
        "columns": column_reports,
        "model_boundary": boundaries,
        "message": (
            f"recovered 5-round AES-128 master key {recovered_key.hex()}" if verified
            else "retracing-boomerang attack did not recover the key in this run"
        ),
        "verification": {},
        "error": None if verified else "attack did not complete on all four column rotations",
        "probability_log2": None,
    }


def verify_attack(result: Dict[str, Any], *, expected_key_hex: Optional[str] = None) -> Dict[str, Any]:
    """Independently verify a 5-round retracing-boomerang key-recovery result."""
    checks: Dict[str, bool] = {}
    try:
        checks["rounds_5_of_10"] = (
            int(result.get("rounds", 0)) == ATTACK_ROUNDS
            and int(result.get("total_rounds", 0)) == FULL_ROUNDS
        )
        key_hex = str(result.get("recovered_key_hex") or "")
        key = bytes.fromhex(key_hex) if key_hex else b""
        checks["key_length"] = len(key) == 16
        pt = bytes.fromhex(str(result.get("check_plaintext_hex") or ""))
        ct = bytes.fromhex(str(result.get("check_ciphertext_hex") or ""))
        checks["reencryption_5_rounds"] = (
            len(pt) == 16 and len(ct) == 16
            and aes.encrypt_block(pt, key, 5) == ct
        )
        if expected_key_hex:
            checks["key_matched"] = (key_hex == str(expected_key_hex).lower())
        checks["boundary"] = (
            "5/10" in str(result.get("model_boundary") or "")
            and "NOT 10-round" in str(result.get("model_boundary") or "")
        )
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "checks": checks, "message": f"verification exception: {exc}"}
    ok = all(checks.values())
    return {
        "ok": ok,
        "checks": checks,
        "message": (
            "5-round re-encryption and boundary checks passed"
            if ok else "one or more 5-round retracing-boomerang verification checks failed"
        ),
    }


def to_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# AES-128 5 轮 Retracing Boomerang / Yoyo 密钥恢复",
        "",
        f"- 轮数：{result.get('rounds')}/{result.get('total_rounds')}（reduced-round，公共 5 轮攻击复现）",
        f"- 状态：**{result.get('status')}**（verified={result.get('verified')}，key_matched={result.get('key_matched')}）",
        f"- 恢复主密钥：`{result.get('recovered_key_hex')}`",
        f"- 数据/时间/内存文献界：2^{result.get('data_complexity_log2')} / 2^{result.get('time_complexity_log2')} / 2^{result.get('memory_complexity_log2')}（ACC 模型）",
        f"- 实际用时：{result.get('observed_seconds')}s",
        f"- 边界：{result.get('model_boundary')}",
        f"- 来源：{result.get('attack_source')}",
        "",
        "## 各列旋转",
        "",
    ]
    for col in result.get("columns") or []:
        lines.append(
            f"- shift={col.get('shift')}：status={col.get('status')}，"
            f"base_pair={col.get('base_pair_index')}，row={col.get('row_index')}，"
            f"friends={col.get('friend_indices')}，candidates={col.get('candidate_count')}，"
            f"chosen={col.get('chosen_candidate')}"
        )
    lines.append("")
    return "\n".join(lines)
