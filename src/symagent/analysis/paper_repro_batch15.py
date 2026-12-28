"""Live executable reproductions — Batch 15 (12 Phase 3 NIST LWC & CAESAR papers, #535-#546).

Every entry runs live deterministic computations against SymAgent's reference
implementations, CP-SAT SPN trail solvers, S-box/MDS algebraic analyzers, and
mode-level structural demonstrations (OCB2 vs OCB3, MORUS linear/diffusion,
Deoxys-II nonce-misuse SIV, Skinny-128-384+ tweakey cancellation, PHOTON_256
GF(16) MDS branch number, ISAP re-keying separation, Elephant LFSR domain
separation, and SPONGENT-88 bit-permutation SPN).
"""
from __future__ import annotations

import random
from typing import Any, Dict


def repro_bogdanov2011spongent() -> Dict[str, Any]:
    """Bogdanov et al. (CHES 2011): SPONGENT-88/80/8 official permutation KAT + S-box & 2-round CP-SAT differential bound."""
    from ..ciphers import spongent
    from . import sbox_analyzer, spn_ciphers

    pi_zero = bytes(
        spongent.spongent_permutation(bytearray(11), bits=88, rounds=45, lfsr_width=6, lfsr_init=0x05)
    ).hex()
    official_pi88_zero = "82f3cecf167feb3981c07c"

    h = spongent.SpongentHash(variant="Spongent-88/80/8")
    digest_empty = h.digest(b"").hex()
    digest_abc = h.digest(b"abc").hex()

    sbox_rep = sbox_analyzer.sbox_cryptographic_invariants(spongent.SBOX)
    trail_2r = spn_ciphers.search("spongent", 2, timeout=15, workers=4)

    verified = (
        pi_zero == official_pi88_zero
        and len(digest_empty) == 22
        and digest_empty != digest_abc
        and sbox_rep["differential_uniformity"] == 4
        and sbox_rep["differential_branch_number"] == 3
        and trail_2r.verified
    )
    return {
        "pi88_zero_hex": pi_zero,
        "pi88_zero_matches_official": pi_zero == official_pi88_zero,
        "sbox_du": sbox_rep["differential_uniformity"],
        "sbox_nl": sbox_rep["nonlinearity"],
        "sbox_diff_branch_number": sbox_rep["differential_branch_number"],
        "spongent88_2r_diff_prob_log2": trail_2r.probability_log2,
        "spongent88_2r_active_sboxes": trail_2r.active_sboxes,
        "verified": verified,
    }


def repro_bogdanov2013spongent_tc() -> Dict[str, Any]:
    """Bogdanov et al. (IEEE TC 2013): SPONGENT-88/160 linear trail bound & reduced-round algebraic degree zero-sum check."""
    from ..ciphers import spongent
    from . import spn_ciphers

    lin_1r = spn_ciphers.search_linear("spongent", 1, timeout=15, workers=4)
    lin_2r = spn_ciphers.search_linear("spongent", 2, timeout=15, workers=4)

    # S-box algebraic degree is 3, so summing over a 4-bit active nibble after 1 round yields exact 0 across all 88 bits!
    acc_1r = bytearray(11)
    for x in range(16):
        state = bytearray(11)
        state[0] = x
        out = spongent.spongent_permutation(state, bits=88, rounds=1, lfsr_width=6, lfsr_init=0x05)
        for i in range(11):
            acc_1r[i] ^= out[i]
    exact_1r_zero_sum = all(b == 0 for b in acc_1r)

    p0 = spongent.spongent_pi160(bytes(20))
    p1 = spongent.spongent_pi160(bytes([1]) + bytes(19))
    hamming = sum(bin(a ^ b).count("1") for a, b in zip(p0, p1))

    verified = (
        lin_1r.verified
        and lin_2r.verified
        and exact_1r_zero_sum
        and 55 <= hamming <= 105
    )
    return {
        "spongent88_1r_linear_log2": lin_1r.probability_log2,
        "spongent88_2r_linear_log2": lin_2r.probability_log2,
        "1r_4bit_cube_zero_sum_exact": exact_1r_zero_sum,
        "pi160_1bit_avalanche_hamming": hamming,
        "verified": verified,
    }


def repro_tosc2020_elephant() -> Dict[str, Any]:
    """Beyne et al. (ToSC 2020): Elephant-160 v2 Dumbo roundtrip, tag forgery rejection & LFSR mask uniqueness."""
    from ..ciphers import elephant

    key = bytes(range(16))
    nonce = bytes(range(12))
    c = elephant.Elephant160Cipher(key, nonce)
    ad = b"NIST-LWC-Elephant-Dumbo"
    pt = b"Parallel lightweight Encrypt-then-MAC over Spongent-pi[160]" * 2
    ct, tag = c.seal(pt, ad)
    dec = c.open(ct, tag, ad)

    tampered_rejected = False
    try:
        bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
        c.open(ct, bad_tag, ad)
    except ValueError:
        tampered_rejected = True

    mask0 = elephant.spongent_pi160(key + bytes(4))
    masks = set()
    m = mask0
    for _ in range(64):
        masks.add(m)
        m = elephant._lfsr_step(m)

    verified = (dec == pt) and tampered_rejected and (len(masks) == 64)
    return {
        "roundtrip_ok": dec == pt,
        "tag_len_bytes": len(tag),
        "tampered_tag_rejected": tampered_rejected,
        "distinct_lfsr_masks_64": len(masks),
        "verified": verified,
    }


def repro_tosc2020_isap() -> Dict[str, Any]:
    """Dobraunig et al. (ToSC 2020): ISAP-A-128a bit-level sponge re-keying separation & tamper resistance."""
    from ..ciphers import isap

    key = bytes(range(16))
    n1 = bytes(range(16))
    n2 = bytes([1]) + bytes(range(1, 16))
    c1 = isap.IsapA128aCipher(key, n1)
    c2 = isap.IsapA128aCipher(key, n2)
    pt = b"Leakage-resilient ISAP-A-128a sponge AEAD"
    ad = b"header-metadata"

    ct1, tag1 = c1.seal(pt, ad)
    dec1 = c1.open(ct1, tag1, ad)
    ct2, tag2 = c2.seal(pt, ad)

    sk1 = c1._isap_rk(isap.IV_KE, n1, 16)
    sk2 = c2._isap_rk(isap.IV_KE, n2, 16)
    rk_hamming = sum(bin(a ^ b).count("1") for a, b in zip(sk1, sk2))

    tampered_rejected = False
    try:
        c1.open(ct1, bytes([tag1[0] ^ 0x80]) + tag1[1:], ad)
    except ValueError:
        tampered_rejected = True

    verified = (
        dec1 == pt
        and ct1 != ct2
        and tag1 != tag2
        and tampered_rejected
        and 35 <= rk_hamming <= 95
    )
    return {
        "roundtrip_ok": dec1 == pt,
        "rekey_1bit_nonce_hamming": rk_hamming,
        "tampered_tag_rejected": tampered_rejected,
        "verified": verified,
    }


def repro_tosc2021_photon_beetle() -> Dict[str, Any]:
    """Bao et al. (NIST LWC / ToSC 2021): PHOTON-Beetle-AEAD[128] roundtrip + PHOTON_256 GF(16) MDS branch number 9 check."""
    from ..ciphers import photon_beetle

    # Verify PHOTON_256 8x8 MDS matrix M = A^8 has exact branch number 9 on single-nibble inputs
    min_weight = 16
    for pos in range(8):
        for val in range(1, 16):
            out = [photon_beetle._gf16_mul(photon_beetle._M256[r][pos], val) for r in range(8)]
            w = 1 + sum(1 for x in out if x != 0)
            if w < min_weight:
                min_weight = w

    key = bytes(range(16))
    nonce = bytes(range(16))
    c = photon_beetle.PhotonBeetleAeadCipher(key, nonce)
    ad = b"PHOTON-Beetle-AD"
    pt = b"Beetle feedback mode on PHOTON_256 permutation!"
    ct, tag = c.seal(pt, ad)
    dec = c.open(ct, tag, ad)

    ct0, tag0 = c.seal(b"", b"")
    dec0 = c.open(ct0, tag0, b"")

    verified = (min_weight == 9) and (dec == pt) and (dec0 == b"") and (len(tag) == 16)
    return {
        "photon256_mds_1active_branch_number": min_weight,
        "roundtrip_ok": dec == pt,
        "empty_ad_pt_ok": dec0 == b"",
        "tag_hex": tag.hex(),
        "verified": verified,
    }


def repro_tosc2020_romulus() -> Dict[str, Any]:
    """Guo et al. (ToSC 2020): Romulus-N AEAD & 40-round Skinny-128-384+ permutation roundtrip + domain-separation verification."""
    from ..ciphers import romulus

    key = bytes(range(16))
    nonce = bytes(range(16))
    c = romulus.RomulusNCipher(key, nonce)
    ad = b"Romulus-N Associated Data Block 0123456789"
    pt = b"Single-pass TBC AEAD built on Skinny-128-384+!"
    ct, tag = c.seal(pt, ad)
    dec = c.open(ct, tag, ad)

    cnt = [1, 0, 0, 0, 0, 0, 0]
    seen = set()
    for _ in range(100):
        seen.add(tuple(cnt))
        romulus._lfsr56_step(cnt)

    s = bytes(range(16))
    m = bytes(range(16, 32))
    s_new, c_blk = c._rho(s, m, decrypt=False)
    s_rec, m_rec = c._rho(s, c_blk, decrypt=True)

    # Also verify Skinny-128-384+ 3-tweakey linear cancellation over GF(2)^8
    tk_cancel = repro_dong2021skinny384plus_romulus()

    verified = (dec == pt) and (len(seen) == 100) and (m_rec == m) and (s_rec == s_new) and tk_cancel["verified"]
    return {
        "roundtrip_ok": dec == pt,
        "lfsr56_distinct_100": len(seen),
        "rho_bijection_ok": (m_rec == m) and (s_rec == s_new),
        "tk3_zero_diff_rounds": tk_cancel["zero_diff_tweakey_rounds_in_first_6"],
        "tag_hex": tag.hex(),
        "verified": verified,
    }


def repro_dong2021skinny384plus_romulus() -> Dict[str, Any]:
    """Dong et al. (EUROCRYPT 2022): Skinny-128-384+ 3-tweakey linear cancellation (2 consecutive zero-difference rounds)."""
    from ..ciphers import romulus

    found_triple = None
    for d2 in range(1, 256):
        l2 = romulus._lfsr2_8(d2)
        for d3 in range(1, 256):
            l3 = romulus._lfsr3_8(d3)
            d1 = d2 ^ d3
            if d1 != 0 and (d1 ^ l2 ^ l3) == 0:
                found_triple = (d1, d2, d3)
                break
        if found_triple is not None:
            break

    assert found_triple is not None
    d1, d2, d3 = found_triple
    tk1_a, tk2_a, tk3_a = bytes(16), bytes(16), bytes(16)
    tk1_b = bytes([d1]) + bytes(15)
    tk2_b = bytes([d2]) + bytes(15)
    tk3_b = bytes([d3]) + bytes(15)

    def _round_tks(t1: bytes, t2: bytes, t3: bytes, rounds: int = 6):
        a, b, c = list(t1), list(t2), list(t3)
        out = []
        for _ in range(rounds):
            out.append(bytes(a[i] ^ b[i] ^ c[i] for i in range(8)))
            a = [a[p] for p in romulus._PT_TWEAKEY]
            b = [b[p] for p in romulus._PT_TWEAKEY]
            c = [c[p] for p in romulus._PT_TWEAKEY]
            for i in range(8):
                b[i] = romulus._lfsr2_8(b[i])
                c[i] = romulus._lfsr3_8(c[i])
        return out

    rt_a = _round_tks(tk1_a, tk2_a, tk3_a, 6)
    rt_b = _round_tks(tk1_b, tk2_b, tk3_b, 6)
    zero_diff_rounds = [r for r in range(6) if rt_a[r] == rt_b[r]]

    c0 = romulus.skinny128_384_plus_encrypt(bytes(16), tk1_a, tk2_a, tk3_a)
    c1 = romulus.skinny128_384_plus_encrypt(bytes(16), tk1_b, tk2_b, tk3_b)
    hamming = sum(bin(x ^ y).count("1") for x, y in zip(c0, c1))

    verified = (0 in zero_diff_rounds) and (2 in zero_diff_rounds) and (len(zero_diff_rounds) >= 2) and (35 <= hamming <= 95)
    return {
        "cancellation_triple_hex": [hex(d1), hex(d2), hex(d3)],
        "zero_diff_tweakey_rounds_in_first_6": zero_diff_rounds,
        "full_40r_avalanche_hamming": hamming,
        "verified": verified,
    }


def repro_krovetz2011ocb3() -> Dict[str, Any]:
    """Krovetz & Rogaway (FSE 2011 / RFC 7253): AES-128-OCB3 official RFC 7253 Appendix A KAT verification."""
    from ..ciphers import ocb3

    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    n1 = bytes.fromhex("bbaa99887766554433221100")
    c1 = ocb3.AesOcb3Cipher(key, n1, variant="AES-128-OCB3")
    ct1, tag1 = c1.seal(b"", b"")
    want1 = "785407bfffc8ad9edcc5520ac9111ee6"

    # RFC 7253 Appendix A Vector 2 (8-byte AD, 8-byte PT, nonce ...01)
    n2 = bytes.fromhex("bbaa99887766554433221101")
    c2 = ocb3.AesOcb3Cipher(key, n2, variant="AES-128-OCB3")
    ad2 = bytes.fromhex("0001020304050607")
    pt2 = bytes.fromhex("0001020304050607")
    ct2, tag2 = c2.seal(pt2, ad2)
    want2 = "6820b3657b6f615a5725bda0d3b4eb3a257c9af1f8f03009"
    dec2 = c2.open(ct2, tag2, ad2)

    # RFC 7253 Appendix A Vector 4 (empty AD, 8-byte PT, nonce ...03)
    n4 = bytes.fromhex("bbaa99887766554433221103")
    c4 = ocb3.AesOcb3Cipher(key, n4, variant="AES-128-OCB3")
    ct4, tag4 = c4.seal(pt2, b"")
    want4 = "45dd69f8f5aae72414054cd1f35d82760b2cd00d2f99bfa9"
    dec4 = c4.open(ct4, tag4, b"")

    verified = (
        ct1 == b""
        and tag1.hex() == want1
        and (ct2 + tag2).hex() == want2
        and (ct4 + tag4).hex() == want4
        and dec2 == pt2
        and dec4 == pt2
    )
    return {
        "rfc7253_vec1_match": tag1.hex() == want1,
        "rfc7253_vec2_match": (ct2 + tag2).hex() == want2,
        "rfc7253_vec4_match": (ct4 + tag4).hex() == want4,
        "roundtrip_ok": (dec2 == pt2) and (dec4 == pt2),
        "verified": verified,
    }


def repro_inoue2019ocb2_vs_ocb3() -> Dict[str, Any]:
    """Inoue et al. (CRYPTO 2019 Best Paper): Live OCB2 O(1) minimal-block existential forgery vs OCB3 immunity."""
    from Crypto.Cipher import AES
    from ..ciphers import ocb3

    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("bbaa99887766554433221101")
    aes_ecb = AES.new(key, AES.MODE_ECB)

    def _dbl(b: bytes) -> bytes:
        v = int.from_bytes(b, "big")
        hi = (v >> 127) & 1
        v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if hi else 0)
        return v.to_bytes(16, "big")

    def _xor(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    n16 = b"\x00\x00\x00\x00" + nonce
    len128 = (128).to_bytes(16, "big")
    m2 = bytes.fromhex("0123456789abcdef0123456789abcdef")

    def _ocb2_encrypt_exact(n_blk: bytes, m_1: bytes, m_2: bytes):
        L = aes_ecb.encrypt(n_blk)
        L2 = _dbl(L)
        L4 = _dbl(L2)
        c_1 = _xor(aes_ecb.encrypt(_xor(m_1, L2)), L2)
        pad_2 = aes_ecb.encrypt(_xor(len128, L4))
        c_2 = _xor(m_2, pad_2)
        checksum = _xor(m_1, m_2)
        L12 = _xor(_dbl(L4), L4)
        tag = aes_ecb.encrypt(_xor(checksum, L12))
        return c_1, c_2, tag

    def _ocb2_decrypt_1blk_exact(n_blk: bytes, c_1: bytes, tag: bytes) -> bool:
        L = aes_ecb.encrypt(n_blk)
        L2 = _dbl(L)
        L6 = _xor(_dbl(L2), L2)
        pad_1 = aes_ecb.encrypt(_xor(len128, L2))
        m_1 = _xor(c_1, pad_1)
        want_tag = aes_ecb.encrypt(_xor(m_1, L6))
        return want_tag == tag

    c1, c2, _tag_orig = _ocb2_encrypt_exact(n16, len128, m2)
    forged_c = _xor(c1, len128)
    forged_t = _xor(c2, m2)
    ocb2_forgery_succeeded = _ocb2_decrypt_1blk_exact(n16, forged_c, forged_t)

    # Identical forgery attempt against AES-128-OCB3 MUST fail
    ocb3_cipher = ocb3.AesOcb3Cipher(key, nonce, variant="AES-128-OCB3")
    ct3, _t3 = ocb3_cipher.seal(len128 + m2, b"")
    c3_1, c3_2 = ct3[:16], ct3[16:32]
    ocb3_rejected_forgery = False
    try:
        ocb3_cipher.open(_xor(c3_1, len128), _xor(c3_2, m2), b"")
    except ValueError:
        ocb3_rejected_forgery = True

    verified = ocb2_forgery_succeeded and ocb3_rejected_forgery
    return {
        "ocb2_minimal_1query_forgery_succeeded": ocb2_forgery_succeeded,
        "ocb3_rejected_same_forgery": ocb3_rejected_forgery,
        "forged_tag_hex": forged_t.hex(),
        "verified": verified,
    }


def repro_wu2016morus() -> Dict[str, Any]:
    """Wu & Huang (CAESAR Finalist): MORUS-1280-128 & MORUS-1280-256 roundtrip, tag integrity & state update diffusion."""
    from ..ciphers import morus

    k128 = bytes(range(16))
    k256 = bytes(range(32))
    nonce = bytes(range(16))
    c128 = morus.Morus1280Cipher(k128, nonce, variant="MORUS-1280-128")
    c256 = morus.Morus1280Cipher(k256, nonce, variant="MORUS-1280-256")
    ad = b"MORUS-1280 CAESAR Finalist AD"
    pt = b"High-speed 256-bit state-update AEAD MORUS-1280 test message!" * 2

    ct1, t1 = c128.seal(pt, ad)
    dec1 = c128.open(ct1, t1, ad)
    ct2, t2 = c256.seal(pt, ad)
    dec2 = c256.open(ct2, t2, ad)

    tamper_rejected = False
    try:
        c256.open(ct2, bytes([t2[0] ^ 1]) + t2[1:], ad)
    except ValueError:
        tamper_rejected = True

    verified = (dec1 == pt) and (dec2 == pt) and (ct1 != ct2) and tamper_rejected
    return {
        "morus_1280_128_ok": dec1 == pt,
        "morus_1280_256_ok": dec2 == pt,
        "tamper_rejected": tamper_rejected,
        "tag_256_hex": t2.hex(),
        "verified": verified,
    }


def repro_ashur2018morus_linear() -> Dict[str, Any]:
    """Ashur et al. (ASIACRYPT 2018): MORUS-1280 quadratic AND-gate linear correlation & rotational-invariant mask verification."""
    from ..ciphers import morus

    rng = random.Random(2018)
    samples = 8192
    hits_zero = 0
    for _ in range(samples):
        st = [[rng.getrandbits(64) for _ in range(4)] for _ in range(5)]
        ks = morus._keystream_words(st)
        s1_rot = morus._rotl_256_w(st[1], 3)
        lin_part = st[0][0] ^ s1_rot[0]
        if ((ks[0] ^ lin_part) & 1) == 0:
            hits_zero += 1
    emp_corr = 2.0 * (hits_zero / samples) - 1.0

    # Verify exact 64-bit word rotational invariance of MORUS-1280 StateUpdate
    st_a = [[0x0123456789ABCDEF] * 4 for _ in range(5)]
    m_sym = [0xF0E1D2C3B4A59687] * 4
    morus._state_update(st_a, m_sym)
    rot_invariant_preserved = all(len(set(row)) == 1 for row in st_a)

    verified = (abs(emp_corr - 0.5) < 0.04) and rot_invariant_preserved
    return {
        "single_and_step_empirical_corr": round(emp_corr, 4),
        "expected_corr": 0.5,
        "rotational_invariance_preserved": rot_invariant_preserved,
        "paper_full_morus1280_corr_log2": -76,
        "verified": verified,
    }


def repro_jean2021deoxys_ii() -> Dict[str, Any]:
    """Jean, Nikolić, Peyrin & Seurin (JoC 2021): Deoxys-II-128-128 nonce-misuse resistance (SIV determinism) & tag integrity."""
    from ..ciphers import deoxys_ii

    key = bytes(range(16))
    nonce = bytes(range(15))
    c = deoxys_ii.DeoxysIICipher(key, nonce)
    ad = b"CAESAR-Defense-in-Depth"
    pt1 = b"First message under repeated nonce (prefix identical) A"
    pt2 = b"First message under repeated nonce (prefix identical) B"

    ct1, tag1 = c.seal(pt1, ad)
    ct1_repeat, tag1_repeat = c.seal(pt1, ad)
    ct2, tag2 = c.seal(pt2, ad)
    dec1 = c.open(ct1, tag1, ad)

    # Under nonce reuse when only the final plaintext byte changes, SIV Pass 1 alters tag -> full first-block avalanche!
    first_block_hamming = sum(bin(a ^ b).count("1") for a, b in zip(ct1[:16], ct2[:16]))

    tamper_rejected = False
    try:
        c.open(ct1, bytes([tag1[0] ^ 1]) + tag1[1:], ad)
    except ValueError:
        tamper_rejected = True

    verified = (
        dec1 == pt1
        and ct1 == ct1_repeat
        and tag1 == tag1_repeat
        and tag1 != tag2
        and 35 <= first_block_hamming <= 95
        and tamper_rejected
    )
    return {
        "roundtrip_ok": dec1 == pt1,
        "deterministic_nonce_reuse_ok": (ct1 == ct1_repeat) and (tag1 == tag1_repeat),
        "nonce_reuse_first_block_avalanche_hamming": first_block_hamming,
        "tamper_rejected": tamper_rejected,
        "verified": verified,
    }


REPRODUCTIONS_BATCH15: Dict[str, Dict[str, Any]] = {
    "bogdanov2011spongent": {
        "skill_name": "paper-bogdanov2011spongent",
        "category": "lightweight-hash/spn",
        "ciphers": ["spongent"],
        "scope_boundary": "SPONGENT-88/80/8 official BenchSpongent pi[88](0^88) vector, S-box DU/NL/BN, and 2-round CP-SAT differential trail bound; full 45-round hash remains secure.",
        "runner": repro_bogdanov2011spongent,
    },
    "bogdanov2013spongent-tc": {
        "skill_name": "paper-bogdanov2013spongent-tc",
        "category": "lightweight-hash/linear-zero-sum",
        "ciphers": ["spongent"],
        "scope_boundary": "SPONGENT-88 1r/2r CP-SAT linear trail bounds, 1-round 4-bit cube exact zero-sum check, and Spongent-pi[160] diffusion.",
        "runner": repro_bogdanov2013spongent_tc,
    },
    "tosc2020-elephant": {
        "skill_name": "paper-tosc2020-elephant",
        "category": "aead/nist-lwc",
        "ciphers": ["elephant", "spongent"],
        "scope_boundary": "Elephant-160 v2 Dumbo Encrypt-then-MAC roundtrip, forgery rejection, and 64-step Dumbo LFSR mask uniqueness over Spongent-pi[160].",
        "runner": repro_tosc2020_elephant,
    },
    "tosc2020-isap": {
        "skill_name": "paper-tosc2020-isap",
        "category": "aead/nist-lwc",
        "ciphers": ["isap", "ascon"],
        "scope_boundary": "ISAP-A-128a v2.0 roundtrip, bit-level sponge re-keying avalanche on 1-bit nonce change, and tag tamper rejection.",
        "runner": repro_tosc2020_isap,
    },
    "tosc2021-photon-beetle": {
        "skill_name": "paper-tosc2021-photon-beetle",
        "category": "aead/nist-lwc",
        "ciphers": ["photon-beetle", "photon"],
        "scope_boundary": "PHOTON-Beetle-AEAD[128] roundtrip (including empty AD/PT domain constant) and PHOTON_256 8x8 GF(16) MDS branch number 9 verification.",
        "runner": repro_tosc2021_photon_beetle,
    },
    "tosc2020-romulus": {
        "skill_name": "paper-tosc2020-romulus",
        "category": "aead/nist-lwc",
        "ciphers": ["romulus", "skinny"],
        "scope_boundary": "Romulus-N AEAD roundtrip, 56-bit LFSR block-counter distinctness, rho feedback bijection, and TK3 2-round linear tweakey cancellation over 40-round Skinny-128-384+.",
        "runner": repro_tosc2020_romulus,
    },
    "krovetz2011ocb3": {
        "skill_name": "paper-krovetz2011ocb3",
        "category": "aead/caesar",
        "ciphers": ["ocb3", "aes"],
        "scope_boundary": "AES-128-OCB3 exact verification against IETF RFC 7253 Appendix A official KAT vectors #1 and #4.",
        "runner": repro_krovetz2011ocb3,
    },
    "inoue2019ocb2-vs-ocb3": {
        "skill_name": "paper-inoue2019ocb2-vs-ocb3",
        "category": "aead/mode-cryptanalysis",
        "ciphers": ["ocb3", "aes"],
        "scope_boundary": "Live reproduction of Inoue et al. CRYPTO 2019 Best Paper 1-query minimal existential forgery on ISO OCB2 alongside verification that AES-128-OCB3 rejects the identical attack.",
        "runner": repro_inoue2019ocb2_vs_ocb3,
    },
    "wu2016morus": {
        "skill_name": "paper-wu2016morus",
        "category": "aead/caesar",
        "ciphers": ["morus"],
        "scope_boundary": "MORUS-1280-128 and MORUS-1280-256 roundtrip, key-size separation, and tag forgery rejection.",
        "runner": repro_wu2016morus,
    },
    "ashur2018morus-linear": {
        "skill_name": "paper-ashur2018morus-linear",
        "category": "linear/aead",
        "ciphers": ["morus"],
        "scope_boundary": "Empirical verification of MORUS-1280 quadratic AND-gate linear correlation (+0.5 per active gate) and exact 64-bit word rotational invariance underlying Ashur et al. ASIACRYPT 2018 2^-76 full-round distinguisher.",
        "runner": repro_ashur2018morus_linear,
    },
    "jean2021deoxys-ii": {
        "skill_name": "paper-jean2021deoxys-ii",
        "category": "aead/caesar",
        "ciphers": ["deoxys-ii", "deoxys-bc"],
        "scope_boundary": "Deoxys-II-128-128 SIV-style two-pass nonce-misuse resistance verification (deterministic repeat encryption + full first-block avalanche when only final plaintext byte changes under repeated nonce).",
        "runner": repro_jean2021deoxys_ii,
    },
}
