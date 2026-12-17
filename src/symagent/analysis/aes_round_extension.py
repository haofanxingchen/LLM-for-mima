"""Round-extension feasibility audit: lifting the 5-round retracing attack upward.

This module attempts to push the runnable 5-round AES-128 retracing-boomerang
attack toward 6-10 rounds and records the concrete barrier:

* **Final-round stripping feasibility**: a 6-round standard AES oracle can be
  turned into an inner 5-round standard oracle *if the complete 16-byte final
  round key K6 is known* (strip the final SB/SR/ARK layer; apply inverse
  MixColumns to obtain the standard 5-round final-round form).  We verify this
  equivalence numerically and demonstrate that, with the true K6 supplied, the
  5-round attack recovers the master key from the 6-round oracle.  Without K6,
  all 128 bits of K6 must be guessed: a naive extension costs at least 2^128
  key guesses (plus attack overhead), i.e. no practical 6-round attack.
* **Wide-trail boomerang / retracing single-trail bounds**: using the proven
  active-S-box lower bounds for 1..10 rounds and S-box DP=2^-6 / correlation
  2^-3, we compute coarse single-trail data bounds for 6-10 rounds.  These
  bounds are not tight for truncated/mixture boomerang attacks (e.g. 6-round
  truncated boomerang has data 2^59 vs the single-trail bound here), but they
  show that no single-trail boomerang/retracing path reaches 10 rounds below
  2^128.

This is a **negative/feasibility audit** for the 10-round target, not a
10-round key-recovery attack and not an attack stronger than public results.
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..ciphers import aes
from . import aes_retracing_boomerang as rb

FULL_ROUNDS = 10
SBOX = rb.SBOX
INV_SBOX = rb.INV_SBOX
SR_PERM = rb.SR_PERM
INV_SR_PERM = rb.INV_SR_PERM

# Known proven wide-trail active-S-box lower bounds for AES (1..10 rounds).
ACTIVE_LOWER = {1: 1, 2: 5, 3: 9, 4: 25, 5: 26, 6: 30, 7: 34, 8: 50, 9: 51, 10: 55}


# ---------------------------------------------------------------------------
# Fast 6-round AES (for the stripping equivalence / known-key demo)
# ---------------------------------------------------------------------------

def encrypt6_roundkeys(plaintext: bytes, round_keys: Sequence[bytes]) -> bytes:
    st = [plaintext[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 6):
        st = [SBOX[st[SR_PERM[j]]] for j in range(16)]
        st = rb._mix_columns_fast(st)
        rk = round_keys[rnd]
        st = [st[i] ^ rk[i] for i in range(16)]
    st = [SBOX[st[SR_PERM[j]]] for j in range(16)]
    rk = round_keys[6]
    return bytes(st[i] ^ rk[i] for i in range(16))


def decrypt6_roundkeys(ciphertext: bytes, round_keys: Sequence[bytes]) -> bytes:
    st = [ciphertext[i] ^ round_keys[6][i] for i in range(16)]
    st = [INV_SBOX[st[INV_SR_PERM[j]]] for j in range(16)]
    rk = round_keys[5]
    st = [st[i] ^ rk[i] for i in range(16)]
    for rnd in range(5, 0, -1):
        st = rb._inv_mix_columns_fast(st)
        st = [INV_SBOX[st[INV_SR_PERM[j]]] for j in range(16)]
        rk = round_keys[rnd - 1]
        st = [st[i] ^ rk[i] for i in range(16)]
    return bytes(st)


def strip_final_round_6(ciphertext6: bytes, final_round_key: bytes) -> bytes:
    """Invert the final round of 6-round AES: C6 = ARK_K6(SR(SB(X5)))."""
    if len(ciphertext6) != 16 or len(final_round_key) != 16:
        raise ValueError("ciphertext and final round key must be 16 bytes")
    st = [ciphertext6[i] ^ final_round_key[i] for i in range(16)]
    # SR and SB commute; inverse is InvSR then InvSB.
    return bytes(INV_SBOX[st[INV_SR_PERM[j]]] for j in range(16))


class SixToFiveStrippedOracle:
    """Oracle for the inner 5-round cipher obtained by stripping 6-round final round.

    Requires the guessed 6-round final round key ``k6_guess``.  The oracle applies
    optional column rotation for the four retracing-boomerang shifts.
    """

    def __init__(self, round_keys6: Sequence[bytes], k6_guess: bytes, shift: int = 0) -> None:
        self.round_keys6 = list(round_keys6)
        self.k6 = bytes(k6_guess)
        self.shift = int(shift) % 4

    def encrypt(self, plaintext: bytes) -> bytes:
        p = rb._rotate_columns(plaintext, self.shift)
        c6 = encrypt6_roundkeys(p, self.round_keys6)
        x5 = strip_final_round_6(c6, self.k6)
        c5 = bytes(rb._inv_mix_columns_fast(list(x5)))
        return rb._rotate_columns(c5, -self.shift)

    def decrypt(self, ciphertext5: bytes) -> bytes:
        c5 = rb._rotate_columns(ciphertext5, self.shift)
        x5 = rb._mix_columns_fast(list(c5))
        st = [x5[j] for j in range(16)]
        st = [SBOX[st[SR_PERM[j]]] for j in range(16)]
        c6 = bytes(st[i] ^ self.k6[i] for i in range(16))
        p = decrypt6_roundkeys(c6, self.round_keys6)
        return rb._rotate_columns(p, -self.shift)


# ---------------------------------------------------------------------------
# Probe: round-extension boundary
# ---------------------------------------------------------------------------

def _boomerang_single_trail_bounds(rounds_list: Sequence[int] = (6, 7, 8, 9, 10)) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for total in rounds_list:
        best_standard = None
        best_retrace = None
        best_split = None
        for r1 in range(1, int(total)):
            r2 = int(total) - r1
            a1, a2 = ACTIVE_LOWER[r1], ACTIVE_LOWER[r2]
            # Single trail probability <= 2^(-6 a); standard boomerang data ~ 1/p^2 q^2;
            # retracing/shifting saves one q factor: ~1/(p^2 q) or 1/(p q^2).
            standard_data_log2 = 12 * (a1 + a2)
            retrace_data_log2 = 6 * min(2 * a1 + a2, a1 + 2 * a2)
            if best_standard is None or standard_data_log2 < best_standard:
                best_standard = standard_data_log2
            if best_retrace is None or retrace_data_log2 < best_retrace:
                best_retrace = retrace_data_log2
                best_split = (r1, r2)
        rows.append({
            "rounds": int(total),
            "best_split": list(best_split) if best_split else None,
            "standard_boomerang_single_trail_data_log2": best_standard,
            "retracing_single_trail_data_log2": best_retrace,
            "below_bruteforce_2_128": bool(best_retrace is not None and best_retrace < 128),
            "note": (
                "Coarse single-trail wide-trail bound, not tight for truncated/"
                "mixture boomerang structures and not a key-recovery proof."
            ),
        })
    return rows


def round_extension_probe(*, key_hex: str = "000102030405060708090a0b0c0d0e0f",
                          seed: int = 42) -> Dict[str, Any]:
    """Run the final-round stripping equivalence and known-K6 extension demo."""
    key = bytes.fromhex(str(key_hex))
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    rks6 = aes.expand_key(key, 6)
    rks5 = aes.expand_key(key, 5)
    k5_mod = bytes(aes.inv_mix_columns(list(rks5[5])))
    rks5_mod = list(rks5)
    rks5_mod[5] = k5_mod
    rng = random.Random(int(seed) ^ 0x5151)
    # 1) Verify the 6->5 stripping equivalence for several plaintexts/shifts.
    equivalence_checks = []
    for shift in range(4):
        ok = True
        stripped = SixToFiveStrippedOracle(rks6, rks6[6], shift=shift)
        standard = rb._RoundOracle(rks5_mod, shift=shift)
        for _ in range(4):
            p = bytes(rng.randrange(256) for _ in range(16))
            c1 = stripped.encrypt(p)
            c2 = standard.encrypt(p)
            if c1 != c2 or stripped.decrypt(c1) != p:
                ok = False
                break
        equivalence_checks.append(ok)
    equivalence_ok = all(equivalence_checks)
    # 2) With the true K6 supplied, run the 5-round attack on the stripped oracle
    #    and recover the master key (this demonstrates the mechanism, not a
    #    keyless 6-round attack).
    t0 = time.time()
    rotation_seeds = (42, 21, 33, 152)
    recovered = [None] * 16
    demo_ok = True
    t_attack = time.time()
    for shift in range(4):
        inner = SixToFiveStrippedOracle(rks6, rks6[6], shift=shift)
        col = rb.recover_one_shifted_column(
            inner, seed=rotation_seeds[shift], max_base_pairs=1,
            max_friend_pairs=256,
        )
        if col is None:
            demo_ok = False
            break
        chosen = col["candidates"][0]
        for pos, value in zip((0, 5, 10, 15), chosen):
            c, r = pos // 4, pos % 4
            recovered[4 * ((c - shift) % 4) + r] = value
    recovered_key = bytes(v for v in recovered) if all(v is not None for v in recovered) else None
    demo_key_match = bool(recovered_key == key) if recovered_key is not None else False
    demo_elapsed = round(time.time() - t_attack, 3)
    # 3) Final-round key dependency: all 16 K6 bytes are needed to strip final
    #    round for arbitrary oracle queries; flipping any byte changes the inner
    #    ciphertext.
    flip_changes = 0
    p_test = bytes(rng.randrange(256) for _ in range(16))
    base_inner = SixToFiveStrippedOracle(rks6, rks6[6], shift=0).encrypt(p_test)
    for i in range(16):
        bad_k6 = bytearray(rks6[6])
        bad_k6[i] ^= 0x01
        changed = SixToFiveStrippedOracle(rks6, bytes(bad_k6), shift=0).encrypt(p_test)
        if changed != base_inner:
            flip_changes += 1
    bounds = _boomerang_single_trail_bounds()
    verified = bool(
        equivalence_ok and demo_ok and demo_key_match
        and flip_changes == 16
        and all(not row["below_bruteforce_2_128"] for row in bounds)
    )
    return {
        "probe": "round_extension_to_6_plus_rounds",
        "source_domain": "round extension / final-round stripping / wide-trail boomerang bounds",
        "stripping_equivalence_verified": bool(equivalence_ok),
        "final_round_key_bytes_needed": 16,
        "final_round_key_bits_needed": 128,
        "naive_extension_min_key_guesses_log2": 128.0,
        "single_byte_k6_flips_changing_inner_state": flip_changes,
        "known_final_key_demo": {
            "verified": bool(demo_ok and demo_key_match),
            "recovered_key_hex": recovered_key.hex() if recovered_key is not None else None,
            "key_matched": demo_key_match,
            "elapsed_seconds": demo_elapsed,
            "rotation_seeds": list(rotation_seeds),
            "boundary": (
                "Demonstrates the 6-round extension mechanism only with the true "
                "16-byte final round key K6 supplied; without K6 all 2^128 guesses "
                "are required, which is not a practical 6-round attack."
            ),
        },
        "boomerang_single_trail_bounds": bounds,
        "practical_6_round_blackbox_break": False,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "verified": verified,
        "boundary": (
            "Round-extension feasibility audit: stripping one outer round of "
            "6-round AES to reuse the 5-round retracing attack requires guessing "
            "the entire 128-bit final round key; single-trail wide-trail "
            "boomerang/retracing bounds for 6-10 rounds are all far above 2^128. "
            "This is not a 6-round or 10-round practical key-recovery attack and "
            "does not break full AES."
        ),
    }
