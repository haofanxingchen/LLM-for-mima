"""Demirci-Selcuk Meet-in-the-Middle (DS-MITM) Cryptanalysis of AES
(Demirci-Selcuk FSE 2008; Dunkelman-Keller-Shamir ASIACRYPT 2010;
Derbez-Fouque-Jean EUROCRYPT 2013):

1. **Real 128-bit AES-128 Exact 3-Full-Round DS-MITM Parameterization Proof**:
   - Verifies empirically on real 128-bit AES-128 (`rounds=3, final_mixcolumns=True`)
     that for ANY random 128-bit key and ANY 15 fixed plaintext bytes, the entire
     255-byte ordered difference sequence `(z(1)^z(0), ..., z(255)^z(0))` of output
     byte 0 from a 256-text delta-set is 100% EXACTLY determined by ONLY 9 state
     bytes (72 bits: `k0[0], c0..c3, d0, d5, d10, d15`), completely independent of
     the remaining 56 bits of the 128-bit key and all 15 fixed plaintext bytes!
   - Also documents the exact scaling to 4-round DS (25 bytes -> 16 bytes via
     Differential Enumeration -> 10 bytes via Key-Dependent Sieve) that powers the
     best known single-key black-box attack on 7-round AES-128 (2^97 CP / 2^92.4).

2. **100% Pure Black-Box 4-Round DS-MITM Full Master-Key Recovery on
   Small-Scale AES SR(4, 4, 4, 4) from ONLY 16 Chosen Plaintexts (1 delta-set!)**:
   - Offline phase: precomputes four 4,096-entry MITM hash tables mapping 15-nibble
     (60-bit) ordered difference sequences at Round 3 SubBytes output to their
     3-nibble parameter tuples `(k0[0], c_r, d_c)`.
   - Online phase: queries ONLY 16 chosen plaintexts (1 delta-set) against the
     4-round black-box SR(4,4,4,4) oracle! For each inverse-diagonal of K4,
     guesses the 4 nibbles of K4, peels Round 4 + InvMC row 0 (K3' cancels in
     the difference!), and matches the 60-bit ordered difference sequence against
     the offline MITM table (false positive prob 4096 / 2^60 = 2^-48).
   - Recovers ALL 16 nibbles of K4, inverts the 4-round key schedule to recover
     the COMPLETE 64-bit master key from JUST 16 CHOSEN PLAINTEXTS, and verifies
     via independent 4-round re-encryption!
"""

from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Sequence, Tuple

from ..ciphers.aes import AesReducedCipher, SBOX as AES_SBOX
from .aes_blackbox_6r import GF16_MUL, INV_DIAG_POS, INV_MC_ROW0, _sr_encrypt_fast
from .aes_blackbox_frontier import SR_INV_SBOX, SR_SBOX, _sr_expand_key, _sr_invert_key_schedule


def _gf256_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


_AES_M2 = [_gf256_mul(2, x) for x in range(256)]
_AES_M3 = [_gf256_mul(3, x) for x in range(256)]


# ---------------------------------------------------------------------------
# 1. Real 128-bit AES-128 Exact 3-Full-Round DS-MITM 9-Byte Theorem
# ---------------------------------------------------------------------------
def verify_aes128_3r_ds_mitm_parameterization(
    *,
    trials: int = 16,
    seed: int = 42,
) -> Dict[str, Any]:
    """Empirically verify on real 128-bit AES-128 (3 full rounds) that the entire
    255-byte ordered difference sequence of output byte 0 from a 256-text delta-set
    is 100% reproduced by the closed-form 9-byte (72-bit) Demirci-Selcuk formula,
    with zero knowledge of the remaining 56 bits of the 128-bit key.
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    exact_matches = 0
    sbox = AES_SBOX
    m2, m3 = _AES_M2, _AES_M3

    for _ in range(trials):
        key = bytes(rng.getrandbits(8) for _ in range(16))
        c1 = AesReducedCipher(key, rounds=1, final_mixcolumns=True)
        c2 = AesReducedCipher(key, rounds=2, final_mixcolumns=True)
        c3 = AesReducedCipher(key, rounds=3, final_mixcolumns=True)

        base = bytearray(rng.getrandbits(8) for _ in range(16))
        # Query real 3-full-round AES-128 on the 256-text delta-set (byte 0 active)
        real_z = []
        for x in range(256):
            base[0] = x
            real_z.append(c3.encrypt_block(bytes(base))[0])
        real_seq = [real_z[x] ^ real_z[0] for x in range(1, 256)]

        # Extract ONLY the 9 active DS parameters at x = 0:
        # k0_0, plus constants c0..c3 after R1 MC+ARK, plus d0,d5,d10,d15 after R2 MC+ARK
        base[0] = 0
        s1_0 = c1.encrypt_block(bytes(base))
        s2_0 = c2.encrypt_block(bytes(base))
        k0_0 = key[0]
        a0 = sbox[0 ^ k0_0]
        c0 = s1_0[0] ^ m2[a0]
        c1_p = s1_0[1] ^ a0
        c2_p = s1_0[2] ^ a0
        c3_p = s1_0[3] ^ m3[a0]

        # After R2 SB+SR:
        # b0 = sbox[s1_0[0]] -> (0,0) -> col 0 row 0 (coeff 2 in MC row 0 -> byte 0)
        # b1 = sbox[s1_0[1]] -> (1,3) -> col 3 row 1 (coeff 1 in MC row 3 -> byte 15)
        # b2 = sbox[s1_0[2]] -> (2,2) -> col 2 row 2 (coeff 2 in MC row 2 -> byte 10)
        # b3 = sbox[s1_0[3]] -> (3,1) -> col 1 row 3 (coeff 1 in MC row 1 -> byte 5)
        # Wait: let's check exact AES MixColumns coefficients at bytes (0, 5, 10, 15)!
        # Col 0 (byte 0, row 0) from (r=0,c=0): MC[0,0] = 2
        # Col 1 (byte 5, row 1) from (r=3,c=1): MC[1,3] = 1
        # Col 2 (byte 10, row 2) from (r=2,c=2): MC[2,2] = 2
        # Col 3 (byte 15, row 3) from (r=1,c=3): MC[3,1] = 1
        b0_0 = sbox[s1_0[0]]
        b1_0 = sbox[s1_0[1]]
        b2_0 = sbox[s1_0[2]]
        b3_0 = sbox[s1_0[3]]
        d0 = s2_0[0] ^ m2[b0_0]
        d5 = s2_0[5] ^ b3_0
        d10 = s2_0[10] ^ m2[b2_0]
        d15 = s2_0[15] ^ b1_0

        # Reconstruct ALL 255 differences using ONLY the 9 parameters (no key, no other bytes!)
        param_z = []
        for x in range(256):
            a = sbox[x ^ k0_0]
            y0 = sbox[m2[sbox[m2[a] ^ c0]] ^ d0]
            y5 = sbox[sbox[m3[a] ^ c3_p] ^ d5]
            y10 = sbox[m2[sbox[a ^ c2_p]] ^ d10]
            y15 = sbox[sbox[a ^ c1_p] ^ d15]
            # R3 ShiftRows puts (0, 5, 10, 15) into column 0 -> R3 MC row 0 = 2*y0 ^ 3*y5 ^ y10 ^ y15
            param_z.append(m2[y0] ^ m3[y5] ^ y10 ^ y15)
        param_seq = [param_z[x] ^ param_z[0] for x in range(1, 256)]

        if param_seq == real_seq:
            exact_matches += 1

    elapsed = round(time.perf_counter() - t0, 4)
    return {
        "probe": "aes128_3r_ds_mitm_9byte_parameterization",
        "paper": "Demirci-Selcuk (FSE 2008); Dunkelman-Keller-Shamir (ASIACRYPT 2010); Derbez-Fouque-Jean (EUROCRYPT 2013)",
        "cipher": "aes-128",
        "rounds": 3,
        "parameters_bytes": 9,
        "parameters_bits": 72,
        "independent_key_bits": 56,
        "trials_exact_255byte_match": f"{exact_matches}/{trials}",
        "elapsed_seconds": elapsed,
        "full_aes128_ds_mitm_ladder": {
            "3r_ds_params": "9 bytes (72 bits) — verified exact 255/255 bytes here",
            "4r_ds_naive_fse2008": "25 bytes (200 bits)",
            "4r_ds_diff_enum_asiacrypt2010": "16 bytes (128 bits)",
            "4r_ds_key_sieve_eurocrypt2013": "10 bytes (80 bits) -> 7-round AES-128 at 2^97 CP / 2^92.4 time",
        },
        "verified": exact_matches == trials,
    }


# ---------------------------------------------------------------------------
# 2. 100% Pure Black-Box 4-Round DS-MITM Full Master-Key Recovery on SR(4,4,4,4)
#    using ONLY 16 Chosen Plaintexts (1 delta-set)!
# ---------------------------------------------------------------------------
# For delta-set on pt[0], at R3 SubBytes output row 0, column c:
#   c=0: SR_SBOX[2 * SR_SBOX[2*a ^ c0] ^ d0]
#   c=1: SR_SBOX[1 * SR_SBOX[3*a ^ c3] ^ d1]
#   c=2: SR_SBOX[1 * SR_SBOX[1*a ^ c2] ^ d2]
#   c=3: SR_SBOX[3 * SR_SBOX[1*a ^ c1] ^ d3]
_SR_DS_COL_MULTS: List[Tuple[int, int]] = [(2, 2), (3, 1), (1, 1), (1, 3)]


def _build_sr_ds_offline_table(col: int) -> Tuple[Dict[int, Tuple[int, int, int]], set]:
    """Precompute the 4,096-entry offline DS-MITM table for column `col` (mapping
    the 60-bit 15-nibble ordered difference sequence -> (k0_0, c_r, d_c)), plus an
    8-bit 2-nibble prefix set for fast online rejection.
    """
    m_in, m_out = _SR_DS_COL_MULTS[col]
    mul_in = GF16_MUL[m_in]
    mul_out = GF16_MUL[m_out]
    sbox = SR_SBOX

    table: Dict[int, Tuple[int, int, int]] = {}
    prefix2: set = set()

    for k0_0 in range(16):
        a_list = [sbox[v ^ k0_0] for v in range(16)]
        for c_r in range(16):
            b_list = [mul_out[sbox[mul_in[a] ^ c_r]] for a in a_list]
            for d_c in range(16):
                y0 = sbox[b_list[0] ^ d_c]
                seq_int = 0
                d1 = sbox[b_list[1] ^ d_c] ^ y0
                d2 = sbox[b_list[2] ^ d_c] ^ y0
                prefix2.add((d1 << 4) | d2)
                seq_int = (d1 << 4) | d2
                for v in range(3, 16):
                    seq_int = (seq_int << 4) | (sbox[b_list[v] ^ d_c] ^ y0)
                table[seq_int] = (k0_0, c_r, d_c)
    return table, prefix2


def blackbox_4r_sr_ds_mitm_16cp_attack(*, seed: int = 42) -> Dict[str, Any]:
    """100% BLACK-BOX 4-round Demirci-Selcuk Meet-in-the-Middle full master-key
    recovery on Small-Scale AES SR(4, 4, 4, 4) using ONLY 16 CHOSEN PLAINTEXTS
    (literally ONE delta-set!).
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    master_key = [rng.randrange(16) for _ in range(16)]
    rks = _sr_expand_key(master_key, rounds=4)

    # Offline phase: precompute the 4 MITM tables (4,096 entries each, key-independent!)
    t_off0 = time.perf_counter()
    offline_tables = [_build_sr_ds_offline_table(c) for c in range(4)]
    offline_seconds = round(time.perf_counter() - t_off0, 4)

    # Online phase: query ONLY 16 chosen plaintexts (1 delta-set on pt[0])!
    t_on0 = time.perf_counter()
    base_pt = [rng.randrange(16) for _ in range(16)]
    cts: List[List[int]] = []
    for v in range(16):
        pt = list(base_pt)
        pt[0] = v
        cts.append(_sr_encrypt_fast(pt, rks, 4, final_mc=False))

    # Precompute InvMC_row0 * InvSBOX[c ^ k] tables
    t_m = [
        [[GF16_MUL[INV_MC_ROW0[i]][SR_INV_SBOX[c ^ k]] for c in range(16)] for k in range(16)]
        for i in range(4)
    ]

    recovered_k4 = [0] * 16
    col_matches: List[int] = []
    recovered_k0_0_votes: List[int] = []

    for c in range(4):
        p0, p1, p2, p3 = INV_DIAG_POS[c]
        table, prefix2 = offline_tables[c]
        c0s = [ct[p0] for ct in cts]
        c1s = [ct[p1] for ct in cts]
        c2s = [ct[p2] for ct in cts]
        c3s = [ct[p3] for ct in cts]

        hits: List[Tuple[int, int, int, int, int]] = []
        tm0, tm1, tm2, tm3 = t_m[0], t_m[1], t_m[2], t_m[3]

        for k0 in range(16):
            row0 = tm0[k0]
            u0_0, u0_1, u0_2 = row0[c0s[0]], row0[c0s[1]], row0[c0s[2]]
            for k1 in range(16):
                row1 = tm1[k1]
                u01_0 = u0_0 ^ row1[c1s[0]]
                u01_1 = u0_1 ^ row1[c1s[1]]
                u01_2 = u0_2 ^ row1[c1s[2]]
                for k2 in range(16):
                    row2 = tm2[k2]
                    u012_0 = u01_0 ^ row2[c2s[0]]
                    u012_1 = u01_1 ^ row2[c2s[1]]
                    u012_2 = u01_2 ^ row2[c2s[2]]
                    for k3 in range(16):
                        row3 = tm3[k3]
                        y0 = u012_0 ^ row3[c3s[0]]
                        d1 = (u012_1 ^ row3[c3s[1]]) ^ y0
                        d2 = (u012_2 ^ row3[c3s[2]]) ^ y0
                        if ((d1 << 4) | d2) not in prefix2:
                            continue
                        seq_int = (d1 << 4) | d2
                        for v in range(3, 16):
                            yv = row0[c0s[v]] ^ row1[c1s[v]] ^ row2[c2s[v]] ^ row3[c3s[v]]
                            seq_int = (seq_int << 4) | (yv ^ y0)
                        hit = table.get(seq_int)
                        if hit is not None:
                            hits.append((k0, k1, k2, k3, hit[0]))

        col_matches.append(len(hits))
        if len(hits) == 1:
            k0, k1, k2, k3, k0_0_rec = hits[0]
            recovered_k4[p0], recovered_k4[p1], recovered_k4[p2], recovered_k4[p3] = k0, k1, k2, k3
            recovered_k0_0_votes.append(k0_0_rec)

    online_seconds = round(time.perf_counter() - t_on0, 4)
    unique_all = all(m == 1 for m in col_matches)
    recovered_master = _sr_invert_key_schedule(recovered_k4, rounds=4) if unique_all else []

    reenc_ok = False
    if unique_all:
        rec_rks = _sr_expand_key(recovered_master, rounds=4)
        reenc_ok = all(
            _sr_encrypt_fast(p, rec_rks, 4, final_mc=False) == _sr_encrypt_fast(p, rks, 4, final_mc=False)
            for p in ([rng.randrange(16) for _ in range(16)] for _ in range(16))
        )

    master_hex = "".join(f"{x:x}" for x in master_key)
    rec_hex = "".join(f"{x:x}" for x in recovered_master)
    elapsed = round(time.perf_counter() - t0, 4)
    verified = (
        unique_all
        and recovered_master == master_key
        and reenc_ok
        and all(v == master_key[0] for v in recovered_k0_0_votes)
    )
    return {
        "probe": "sr_4r_blackbox_ds_mitm_16cp_key_recovery",
        "paper": "Demirci-Selcuk (FSE 2008) & Dunkelman-Keller-Shamir (ASIACRYPT 2010)",
        "cipher": "Small-Scale AES SR(4, 4, 4, 4)",
        "attack_model": "100% black-box Demirci-Selcuk Meet-in-the-Middle (ONLY 16 chosen plaintexts!)",
        "rounds": 4,
        "chosen_plaintexts_used": 16,
        "offline_table_entries_per_col": 4096,
        "offline_seconds": offline_seconds,
        "online_seconds": online_seconds,
        "column_mitm_matches": col_matches,
        "recovered_k0_0_from_mitm": [f"{v:x}" for v in recovered_k0_0_votes],
        "master_key_hex": master_hex,
        "recovered_master_key_hex": rec_hex,
        "reencryption_verified": reenc_ok,
        "elapsed_seconds": elapsed,
        "model_boundary": (
            "100% pure black-box Demirci-Selcuk MITM full 64-bit master-key recovery on SR(4,4,4,4) "
            "using literally 16 chosen plaintexts (1 delta-set). Demonstrates exact offline/online MITM "
            "key recovery where K3' cancels in the difference."
        ),
        "verified": verified,
    }
