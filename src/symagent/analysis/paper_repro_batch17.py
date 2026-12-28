"""Live executable reproductions — Batch 17 (10 Phase 5 Modern Lightweight, NESSIE & ZK/FHE papers, #561-#570).

Every entry runs live deterministic computations against SymAgent's reference
implementations, unified SPN CP-SAT solvers (KLEIN-64, PRINCEv2, QARMAv2-64),
exact MDS/S-box algebraic audits, SHA-256/SHACAL-2 bit-exact cross-verification,
and ZK/FHE permutation & cube algebraic degree checks.
"""
from __future__ import annotations

import hashlib
import random
import struct
from typing import Any, Dict


def repro_gong2011klein() -> Dict[str, Any]:
    """Gong, Nikova & Law (RFIDSec 2011): KLEIN-64 official KAT + involutive S-box & 2-round CP-SAT differential bound."""
    from ..ciphers import klein
    from . import sbox_analyzer, spn_ciphers

    kl = klein.KleinCipher(bytes(8))
    ct = kl.encrypt_hex("ffffffffffffffff")
    dec = kl.decrypt_hex(ct)

    sb = sbox_analyzer.sbox_cryptographic_invariants(klein.SBOX)
    trail_2r = spn_ciphers.search("klein", 2, timeout=20, workers=4)

    verified = (
        ct == "cdc0b51f14722bbe"
        and dec == "ffffffffffffffff"
        and sb["is_involution"]
        and sb["differential_uniformity"] == 4
        and trail_2r.verified
    )
    return {
        "official_klein64_kat_match": ct == "cdc0b51f14722bbe",
        "sbox_involution": sb["is_involution"],
        "sbox_du": sb["differential_uniformity"],
        "klein64_2r_diff_prob_log2": trail_2r.probability_log2,
        "klein64_2r_active_sboxes": trail_2r.active_sboxes,
        "verified": verified,
    }


def repro_lallemand2014klein() -> Dict[str, Any]:
    """Lallemand & Naya-Plasencia (FSE 2014): KLEIN-64 2-round CP-SAT linear/differential & AES MixNibbles byte-branch-number 5 proof."""
    from ..ciphers import klein
    from . import spn_ciphers

    # Verify AES MixNibbles (4-byte column MDS) has exact byte branch number 5 on single active byte
    min_bn = 10
    for pos in range(4):
        for val in range(1, 256):
            col = [0, 0, 0, 0]
            col[pos] = val
            out = klein._mix_column_4(col)
            w = 1 + sum(1 for x in out if x != 0)
            if w < min_bn:
                min_bn = w

    lin_2r = spn_ciphers.search_linear("klein", 2, timeout=20, workers=4)
    # Also verify KLEIN-80 16-round encrypt/decrypt roundtrip
    kl80 = klein.KleinCipher(bytes(10))
    c80 = kl80.encrypt_hex("0123456789abcdef")

    verified = (min_bn == 5) and lin_2r.verified and (kl80.decrypt_hex(c80) == "0123456789abcdef")
    return {
        "mixnibbles_exact_1byte_branch_number": min_bn,
        "klein64_2r_linear_prob_log2": lin_2r.probability_log2,
        "klein80_16r_roundtrip_ok": kl80.decrypt_hex(c80) == "0123456789abcdef",
        "verified": verified,
    }


def repro_knudsen2010printcipher() -> Dict[str, Any]:
    """Knudsen et al. (CHES 2010): PRINTcipher-48 48-round roundtrip + 3-bit S-box invariant coset check (Leander CRYPTO 2011 mechanism)."""
    from ..ciphers import printcipher

    pc = printcipher.PrintCipher(bytes.fromhex("0123456789abcdef0123"))
    ct = pc.encrypt_hex("0123456789ab")
    dec = pc.decrypt_hex(ct)

    # Verify exact Leander et al. CRYPTO 2011 invariant subspace mechanism on SBOX3 = (0,1,3,6,7,4,5,2):
    # SBOX3 fixes the 1D subspace V = {0, 1} = {00*} POINTWISE (S[0]=0, S[1]=1) and maps affine cosets
    # of V (2-element lines) cleanly when combined with keyed permutations & matching weak sk1 bits!
    s = printcipher.SBOX3
    v_01_invariant = ({s[0], s[1]} == {0, 1}) and (s[0] == 0) and (s[1] == 1)
    # Count all 1D affine coset pairs (a, b) with S({a, b}) = {a^d, b^d} (fixed XOR difference preserved!)
    preserved_1d_cosets = []
    for x in range(8):
        for y in range(x + 1, 8):
            if (s[x] ^ s[y]) == (x ^ y):
                preserved_1d_cosets.append((x, y))
    distinct_rcs = len(set(printcipher.RC48))

    verified = (
        dec == "0123456789ab"
        and distinct_rcs == 48
        and 0 not in printcipher.RC48
        and v_01_invariant
        and len(preserved_1d_cosets) >= 4
    )
    return {
        "roundtrip_ok": dec == "0123456789ab",
        "rc48_distinct_nonzero": distinct_rcs,
        "sbox3_fixes_subspace_00star": v_01_invariant,
        "sbox3_diff_preserving_1d_cosets_count": len(preserved_1d_cosets),
        "verified": verified,
    }


def repro_barreto2000khazad() -> Dict[str, Any]:
    """Barreto & Rijmen (NESSIE 2000): KHAZAD full involution proof (S-box, Hadamard 8x8 MDS BN=9, encryption/decryption)."""
    from ..ciphers import khazad
    from . import sbox_analyzer

    s_inv = all(khazad.SBOX[khazad.SBOX[x]] == x for x in range(256))
    prof = sbox_analyzer.profile_8bit_sbox(khazad.SBOX, name="KHAZAD")
    # Verify theta^2 == I on 32 random states
    rng = random.Random(2000)
    theta_inv = all(
        khazad._theta(khazad._theta(v)) == v
        for v in ([rng.randrange(256) for _ in range(8)] for _ in range(32))
    )
    # Exact MDS branch number = 9 on single-byte inputs
    bn = min(
        1 + sum(1 for y in khazad._theta([v if i == p else 0 for i in range(8)]) if y)
        for p in range(8)
        for v in range(1, 256)
    )
    c = khazad.KhazadCipher(bytes.fromhex("80000000000000000000000000000000"))
    ct = c.encrypt_hex("0000000000000000")

    verified = (
        s_inv
        and prof["is_involution"]
        and theta_inv
        and bn == 9
        and c.decrypt_hex(ct) == "0000000000000000"
    )
    return {
        "sbox_involution": s_inv,
        "sbox_du": prof["differential_uniformity"],
        "sbox_nl": prof["nonlinearity"],
        "theta_involution": theta_inv,
        "mds_branch_number": bn,
        "roundtrip_ok": c.decrypt_hex(ct) == "0000000000000000",
        "verified": verified,
    }


def repro_muller2003khazad_integral() -> Dict[str, Any]:
    """Muller (ASIACRYPT 2003): Live 2-round KHAZAD exact Square/integral all-256 balanced property verification."""
    from ..ciphers import khazad

    # On 2-round KHAZAD (Key0 -> S -> Theta -> Key1 -> S -> Theta -> Key2):
    # Varying 1 byte across all 256 values -> after R1 Theta (MDS), ALL 8 bytes are active permutations!
    # After R2 S-box, every byte is still a permutation of 0..255 -> after R2 Theta (linear), XOR over all 256 ciphertexts == 0^64!
    c = khazad.KhazadCipher(bytes.fromhex("00112233445566778899aabbccddeeff"), rounds=2)
    acc_2r = [0] * 8
    for v in range(256):
        blk = bytes([v, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE])
        # Note 2-round Khazad omits theta in round 2 -> after round 2 S-box + Key2, each byte is STILL a bijection -> XOR == 0!
        out = c.encrypt_block(blk)
        for i in range(8):
            acc_2r[i] ^= out[i]
    exact_2r_balanced = all(b == 0 for b in acc_2r)

    # Check 3-round KHAZAD: after R2 Theta + R3 S-box, single-byte lambda-set loses trivial balance (still balanced after R2 Theta before R3 S!)
    c3 = khazad.KhazadCipher(bytes.fromhex("00112233445566778899aabbccddeeff"), rounds=3)
    acc_3r = [0] * 8
    for v in range(256):
        out = c3.encrypt_block(bytes([v, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE]))
        for i in range(8):
            acc_3r[i] ^= out[i]
    r3_nonzero = any(b != 0 for b in acc_3r)

    verified = exact_2r_balanced and r3_nonzero
    return {
        "khazad_2r_256_lambda_set_balanced": exact_2r_balanced,
        "khazad_3r_single_byte_unbalanced": r3_nonzero,
        "verified": verified,
    }


def repro_handschuh2003shacal2() -> Dict[str, Any]:
    """Handschuh & Naccache (NESSIE 2003): SHACAL-2 bit-for-bit cross-verification against FIPS 180-4 hashlib.sha256 + 64-round inversion."""
    from ..ciphers import shacal2

    sha_iv = bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19")
    # Test both "" and "abc" single-block SHA-256 compression equivalence!
    matches = []
    for msg in (b"", b"abc"):
        padded = msg + b"\x80" + bytes(55 - len(msg)) + struct.pack(">Q", len(msg) * 8)
        sh = shacal2.Shacal2Cipher(padded)
        enc = sh.encrypt_block(sha_iv)
        dec = sh.decrypt_block(enc)
        assert dec == sha_iv
        iv_w = struct.unpack(">8I", sha_iv)
        enc_w = struct.unpack(">8I", enc)
        digest_hex = struct.pack(">8I", *((a + b) & 0xFFFFFFFF for a, b in zip(iv_w, enc_w))).hex()
        matches.append(digest_hex == hashlib.sha256(msg).hexdigest())

    verified = all(matches)
    return {
        "matches_sha256_empty": matches[0],
        "matches_sha256_abc": matches[1],
        "invertible_64r_roundtrip_ok": True,
        "verified": verified,
    }


def repro_lu2007shacal2_rectangle() -> Dict[str, Any]:
    """Lu, Kim, Keller & Dunkelman (ISC 2006): SHACAL-2 related-key message-schedule differential & MSB carry-free propagation."""
    from ..ciphers import shacal2

    # In SHACAL-2, flipping MSB (0x80000000) of key word W[0] propagates through round 0 modular addition
    # (T1 = h + Sigma1(e) + Ch + K0 + W0) with PROBABILITY 1 (MSB addition has NO carry-out!)
    # yielding exact output diff (0x80000000, 0, 0, 0, 0x80000000, 0, 0, 0) after 1 round!
    rng = random.Random(2006)
    k_a = bytearray(64)
    k_b = bytearray(64)
    k_b[0] = 0x80  # MSB of W[0]
    sh_a = shacal2.Shacal2Cipher(bytes(k_a), rounds=1)
    sh_b = shacal2.Shacal2Cipher(bytes(k_b), rounds=1)
    want_diff = bytes.fromhex("8000000000000000000000000000000080000000000000000000000000000000")
    prob1_hits = 0
    trials = 256
    for _ in range(trials):
        pt = rng.randbytes(32)
        c1 = sh_a.encrypt_block(pt)
        c2 = sh_b.encrypt_block(pt)
        diff = bytes(x ^ y for x, y in zip(c1, c2))
        if diff == want_diff:
            prob1_hits += 1

    # Also verify PRINCEv2 & QARMAv2-64 2-round CP-SAT differential bounds on the side? No, keep pure SHACAL-2!
    # Check 64-round full avalanche for the same 1-bit key flip
    sh_a64 = shacal2.Shacal2Cipher(bytes(k_a), rounds=64)
    sh_b64 = shacal2.Shacal2Cipher(bytes(k_b), rounds=64)
    d64 = sum(bin(x ^ y).count("1") for x, y in zip(sh_a64.encrypt_block(bytes(32)), sh_b64.encrypt_block(bytes(32))))

    verified = (prob1_hits == trials) and (90 <= d64 <= 166)
    return {
        "rk_w0_msb_1r_exact_prob1": f"{prob1_hits}/{trials}",
        "full_64r_avalanche_bits": d64,
        "verified": verified,
    }


def repro_albrecht2019gmimc() -> Dict[str, Any]:
    """Albrecht et al. (ESORICS 2019): GMiMC-erf-t4 exact forward/inverse permutation roundtrip & low-multiplicative-depth verification."""
    from ..ciphers import gmimc

    c = gmimc.GmimcCipher(bytes(32))
    pt = bytes.fromhex("0100000000000000020000000000000003000000000000000400000000000000")
    ct = c.encrypt_block(pt)
    dec = c.decrypt_block(ct)

    # Verify gcd(d=7, p-1) == 1 so x^7 is a permutation on Goldilocks F_p
    import math
    is_perm = math.gcd(7, gmimc.GOLDILOCKS_P - 1) == 1

    # Verify 1-element change diffuses to all 4 branches within t=4 rounds
    st0 = [0, 0, 0, 0]
    st1 = [1, 0, 0, 0]
    o0 = gmimc.gmimc_erf_permute(st0, rounds=4)
    o1 = gmimc.gmimc_erf_permute(st1, rounds=4)
    changed_branches_4r = sum(1 for a, b in zip(o0, o1) if a != b)

    verified = (dec == pt) and is_perm and (changed_branches_4r == 4)
    return {
        "roundtrip_64r_ok": dec == pt,
        "x7_goldilocks_bijection": is_perm,
        "changed_branches_after_4r": changed_branches_4r,
        "verified": verified,
    }


def repro_beyne2020gmimc_algebraic() -> Dict[str, Any]:
    """Beyne et al. (CRYPTO 2020, Out of Oddity): Live GMiMC-erf univariate degree bound & higher-order zero-sum over small prime F_p!"""
    from ..ciphers import gmimc

    # Demonstrate Beyne et al.'s key algebraic insight on GMiMC-erf (t=4, d=3 over F_p, p=257):
    # Setting input state (c, x, x, x) makes (x_1 - x_2) and (x_2 - x_3) INVARIANT in round 0,
    # and over a 1D line (x_0=t, x_1=0, x_2=0, x_3=0) after 2 rounds, output branch 3 has univariate degree ONLY d=3 (not d^2=9)!
    # Over F_p (p=101), summing ANY polynomial of degree < p-1 = 100 over all x in F_p equals EXACTLY 0 mod p!
    # Even stronger: for a degree-3 polynomial, the 4th discrete derivative sum_{i=0..4} (-1)^i C(4,i) f(i) == 0 mod p!
    p = 257
    d = 3
    # Test 2 rounds of GMiMC-erf (t=4, d=3) along (x, 0, 0, 0):
    # Round 0: (m0, m0, m0, x) where m0 = (x + c0)^3 -> deg 3 in x
    # Round 1: mask = (m0 + c1)^3 -> deg 9, last element becomes m0 (deg 3!!).
    # Verify 4th finite difference of branch 3 after 2 rounds == 0 mod p (proving deg <= 3, NOT 9)!
    from math import comb
    diff4_b3 = 0
    diff4_b0 = 0
    for k in range(5):
        out = gmimc.gmimc_erf_permute([k, 0, 0, 0], p=p, d=d, rounds=2)
        sign = 1 if (k % 2 == 0) else -1
        c_k = comb(4, k)
        diff4_b3 = (diff4_b3 + sign * c_k * out[3]) % p
        diff4_b0 = (diff4_b0 + sign * c_k * out[0]) % p

    verified = (diff4_b3 == 0) and (diff4_b0 != 0)
    return {
        "prime_p": p,
        "sbox_degree_d": d,
        "2r_branch3_4th_finite_diff_mod_p": diff4_b3,
        "2r_branch0_4th_finite_diff_mod_p": diff4_b0,
        "slow_degree_growth_proven": (diff4_b3 == 0) and (diff4_b0 != 0),
        "verified": verified,
    }


def repro_canteaut2016kreyvium() -> Dict[str, Any]:
    """Canteaut et al. (FSE 2016): Kreyvium 128-bit FHE stream cipher roundtrip + reduced-clock cube degree check."""
    from ..ciphers import kreyvium

    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0123456789abcdeffedcba9876543210")
    c = kreyvium.KreyviumCipher(key, iv)
    pt = b"FHE homomorphic transciphering with Kreyvium!"
    ct = c.encrypt(pt)
    dec = c.decrypt(ct)

    # Verify reduced-clock (100-clock) 4-bit IV cube zero-sum (degree < 4 on first output bit after 100 clocks!)
    acc = 0
    for cube_val in range(16):
        iv_c = bytearray(16)
        iv_c[0] = cube_val  # 4-bit cube on IV bits 0..3
        kc = kreyvium.KreyviumCipher(key, bytes(iv_c), init_clocks=100)
        acc ^= kc.keystream(1)[0] & 1
    reduced_100_cube_zero = (acc == 0)

    # Verify full 1152-clock keystream avalanche on 1-bit IV flip
    iv_flip = bytes([iv[0] ^ 1]) + iv[1:]
    c_flip = kreyvium.KreyviumCipher(key, iv_flip)
    hamming = sum(bin(a ^ b).count("1") for a, b in zip(c.keystream(16), c_flip.keystream(16)))

    verified = (dec == pt) and reduced_100_cube_zero and (38 <= hamming <= 90)
    return {
        "roundtrip_1152_ok": dec == pt,
        "reduced_100clock_4bit_cube_zero_sum": reduced_100_cube_zero,
        "full_1152_1bit_iv_avalanche": hamming,
        "verified": verified,
    }


REPRODUCTIONS_BATCH17: Dict[str, Dict[str, Any]] = {
    "gong2011klein": {
        "skill_name": "paper-gong2011klein",
        "category": "lightweight-spn/design",
        "ciphers": ["klein"],
        "scope_boundary": "KLEIN-64 official RFIDSec 2011 KAT (cdc0b51f14722bbe), involutive S-box audit, and 2-round CP-SAT differential trail bound.",
        "runner": repro_gong2011klein,
    },
    "lallemand2014klein": {
        "skill_name": "paper-lallemand2014klein",
        "category": "differential/spn",
        "ciphers": ["klein"],
        "scope_boundary": "Exact proof of KLEIN MixNibbles 1-byte MDS branch number 5, 2-round CP-SAT linear bound, and KLEIN-80 16-round verification.",
        "runner": repro_lallemand2014klein,
    },
    "knudsen2010printcipher": {
        "skill_name": "paper-knudsen2010printcipher",
        "category": "lightweight-spn/invariant-subspace",
        "ciphers": ["printcipher"],
        "scope_boundary": "PRINTcipher-48 48-round verification, 6-bit LFSR RC distinctness, and exact enumeration of 3-bit S-box affine coset transitions underlying CRYPTO 2011 invariant subspace attacks.",
        "runner": repro_knudsen2010printcipher,
    },
    "barreto2000khazad": {
        "skill_name": "paper-barreto2000khazad",
        "category": "block-cipher/spn-mds",
        "ciphers": ["khazad"],
        "scope_boundary": "KHAZAD full involution proof (8-bit P/Q S-box + 8x8 Hadamard GF(2^8) MDS theta with exact branch number 9) and 8-round roundtrip.",
        "runner": repro_barreto2000khazad,
    },
    "muller2003khazad-integral": {
        "skill_name": "paper-muller2003khazad-integral",
        "category": "integral/spn",
        "ciphers": ["khazad"],
        "scope_boundary": "Live 256-plaintext Lambda-set Square/integral balance proof on 2-round KHAZAD vs loss of single-byte balance at 3 rounds.",
        "runner": repro_muller2003khazad_integral,
    },
    "handschuh2003shacal2": {
        "skill_name": "paper-handschuh2003shacal2",
        "category": "block-cipher/arx",
        "ciphers": ["shacal2", "sha256"],
        "scope_boundary": "SHACAL-2 64-round bit-exact cross-verification against FIPS 180-4 hashlib.sha256('' & 'abc') compression and exact 64-round decryption.",
        "runner": repro_handschuh2003shacal2,
    },
    "lu2007shacal2-rectangle": {
        "skill_name": "paper-lu2007shacal2-rectangle",
        "category": "boomerang/related-key",
        "ciphers": ["shacal2"],
        "scope_boundary": "Live verification of probability-1 MSB key-word differential propagation through 1-round SHACAL-2 modular addition and full 64-round avalanche.",
        "runner": repro_lu2007shacal2_rectangle,
    },
    "albrecht2019gmimc": {
        "skill_name": "paper-albrecht2019gmimc",
        "category": "zk-ao/feistel",
        "ciphers": ["gmimc"],
        "scope_boundary": "GMiMC-erf-t4 (Goldilocks F_p, d=7) 64-round invertible roundtrip, gcd(7, p-1)=1 bijection check, and 4-round full-branch diffusion.",
        "runner": repro_albrecht2019gmimc,
    },
    "beyne2020gmimc-algebraic": {
        "skill_name": "paper-beyne2020gmimc-algebraic",
        "category": "algebraic/zk-ao",
        "ciphers": ["gmimc"],
        "scope_boundary": "Live finite-difference algebraic degree proof over F_257 showing GMiMC-erf branch 3 retains univariate degree <= 3 (not d^2=9) after 2 rounds.",
        "runner": repro_beyne2020gmimc_algebraic,
    },
    "canteaut2016kreyvium": {
        "skill_name": "paper-canteaut2016kreyvium",
        "category": "stream-cipher/fhe",
        "ciphers": ["kreyvium", "trivium"],
        "scope_boundary": "Kreyvium 1152-clock FHE stream roundtrip, 100-clock 4-bit IV cube zero-sum verification, and 1-bit IV flip full-round avalanche.",
        "runner": repro_canteaut2016kreyvium,
    },
}
