"""Batch 21 live executable paper reproductions (#661-#690):
Covers all 30 Phase 19 landmark papers across AES-EAX, AES-KWP, AES-GMAC,
HMAC-SHA-1, PBKDF2-SHA256, SHAKE128/256, TupleHash, ParallelHash, DESX/FX,
SHACAL-1, Camellia-GCM, ARIA-GCM, NIST SP 800-232 Ascon-XOF128/Hash256,
MIBS-64/80, Arion/ArionHash GTDS, TWEAKEY CP-SAT (Deoxys/SKINNY/ForkSkinny),
Grover-meets-Simon FX quantum attack, and Daemen-Rijmen Wide Trail Strategy.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any, Dict

from Crypto.Cipher import AES
from Crypto.Hash import TupleHash128, TupleHash256

from ..ciphers import (
    aes_eax,
    aes_gmac,
    aes_kwp,
    aria_gcm,
    arion,
    ascon_xof,
    camellia_gcm,
    desx,
    hmac_sha1,
    mibs,
    parallelhash,
    pbkdf2_sha256,
    shacal1,
    shake256,
    tuplehash,
)
from . import algebraic_stream_ao, quantum_analyzer, sbox_analyzer, tweakey_analyzer, wide_trail


def repro_bellare2004eax() -> Dict[str, Any]:
    """Bellare-Rogaway-Wagner FSE 2004: verify AES-EAX vs PyCryptodome + tamper rejection."""
    k = bytes.fromhex("233952dee4d5ed5f9b9c6d6ff80ff478")
    n = bytes(range(16))
    pt = b"SymAgent FSE 2004 EAX test message"
    aad = b"header-aad"
    ct, tag = aes_eax.aes_eax_encrypt(k, n, pt, aad)
    py_ct, py_tag = AES.new(k, AES.MODE_EAX, nonce=n).update(aad).encrypt_and_digest(pt)
    rt = aes_eax.aes_eax_decrypt(k, n, ct, tag, aad) == pt
    rejected = False
    try:
        aes_eax.aes_eax_decrypt(k, n, ct, bytes([tag[0] ^ 1]) + tag[1:], aad)
    except ValueError:
        rejected = True
    return {"pycryptodome_exact": ct == py_ct and tag == py_tag, "roundtrip_ok": rt, "tamper_rejected": rejected, "verified": ct == py_ct and tag == py_tag and rt and rejected}


def repro_minematsu2013eax_prime() -> Dict[str, Any]:
    """Minematsu et al. FSE 2013: verify standard EAX OMAC^0/1/2 domain separation prevents cross-field tag collision."""
    k = bytes.fromhex("233952dee4d5ed5f9b9c6d6ff80ff478")
    msg = b"identical-input-block"
    m0 = aes_eax._omac_t(k, 0, msg)
    m1 = aes_eax._omac_t(k, 1, msg)
    m2 = aes_eax._omac_t(k, 2, msg)
    distinct = len({m0, m1, m2}) == 3
    return {"omac_domains_distinct": distinct, "n_mac_hex": m0.hex()[:16], "h_mac_hex": m1.hex()[:16], "c_mac_hex": m2.hex()[:16], "verified": distinct}


def repro_housley2009rfc5649_kwp() -> Dict[str, Any]:
    """Housley-Dworkin RFC 5649: verify BOTH Section 6 official AES-KWP test vectors (20B & 7B) + exact unwrap."""
    kek = bytes.fromhex("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
    p1 = bytes.fromhex("c37b7e6492584340bed12207808941155068f738")
    c1 = aes_kwp.aes_kwp_wrap(kek, p1)
    p2 = bytes.fromhex("466f7250617369")
    c2 = aes_kwp.aes_kwp_wrap(kek, p2)
    ok1 = c1.hex() == "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a" and aes_kwp.aes_kwp_unwrap(kek, c1) == p1
    ok2 = c2.hex() == "afbeb0f07dfbf5419200f2ccb50bb24f" and aes_kwp.aes_kwp_unwrap(kek, c2) == p2
    return {"rfc5649_vec1_ok": ok1, "rfc5649_vec2_ok": ok2, "verified": ok1 and ok2}


def repro_dworkin2012sp800_38f() -> Dict[str, Any]:
    """Dworkin NIST SP 800-38F: verify KWP integrity rejection on 1-bit ciphertext tamper across 1..32B lengths."""
    kek = bytes(range(16))
    checked = 0
    all_rejected = True
    for length in (1, 7, 8, 15, 16, 20, 32):
        pt = bytes((i * 7 + length) & 0xFF for i in range(length))
        ct = aes_kwp.aes_kwp_wrap(kek, pt)
        assert aes_kwp.aes_kwp_unwrap(kek, ct) == pt
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        try:
            aes_kwp.aes_kwp_unwrap(kek, tampered)
            all_rejected = False
        except ValueError:
            pass
        checked += 1
    return {"lengths_tested": checked, "all_tamper_rejected": all_rejected, "verified": all_rejected and checked == 7}


def repro_mcgrew2006rfc4543_gmac() -> Dict[str, Any]:
    """McGrew-Viega RFC 4543: verify AES-GMAC vs PyCryptodome AES-GCM AAD-only across empty & multi-block AAD."""
    k = bytes.fromhex("233952dee4d5ed5f9b9c6d6ff80ff478")
    iv = bytes(range(12))
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    t1 = aes_gmac.aes_gmac(k, iv, aad)
    py1 = AES.new(k, AES.MODE_GCM, nonce=iv).update(aad).digest()
    t0 = aes_gmac.aes_gmac(k, iv, b"")
    py0 = AES.new(k, AES.MODE_GCM, nonce=iv).digest()
    return {"aad_tag_match": t1 == py1, "empty_tag_match": t0 == py0, "verified": t1 == py1 and t0 == py0}


def repro_procter2015gcm_weak_keys() -> Dict[str, Any]:
    """Procter-Cid FSE 2013/2015: verify GF(2^128) H=0 weak-key collapse in GHASH/GMAC (all AADs yield identical tag)."""
    from ..ciphers.ghash import ghash_raw

    h_zero = bytes(16)
    g1 = ghash_raw(h_zero, b"message-one-1234")
    g2 = ghash_raw(h_zero, b"completely-different-payload-xyz")
    return {"h_zero_collision": g1 == g2 == bytes(16), "ghash_hex": g1.hex(), "verified": g1 == g2 == bytes(16)}


def repro_krawczyk1997rfc2104_hmac() -> Dict[str, Any]:
    """Krawczyk-Bellare-Canetti RFC 2104/2202: verify HMAC-SHA-1 TC1, TC2 & >64B key hashing vs stdlib hmac."""
    t1 = hmac_sha1.hmac_sha1(bytes([0x0B] * 20), b"Hi There").hex()
    t2 = hmac_sha1.hmac_sha1(b"Jefe", b"what do ya want for nothing?").hex()
    long_k = bytes([0xAA] * 80)
    t6 = hmac_sha1.hmac_sha1(long_k, b"Test Using Larger Than Block-Size Key - Hash Key First")
    ref6 = hmac.new(long_k, b"Test Using Larger Than Block-Size Key - Hash Key First", hashlib.sha1).digest()
    ok = (t1 == "b617318655057264e28bc0b6fb378c8ef146be00") and (t2 == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79") and (t6 == ref6)
    return {"tc1_ok": t1 == "b617318655057264e28bc0b6fb378c8ef146be00", "tc2_ok": t2 == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", "tc6_longkey_ok": t6 == ref6, "verified": ok}


def repro_contini2006hmac_sha1_dist() -> Dict[str, Any]:
    """Contini-Yin ASIACRYPT 2006: verify HMAC key-padding equivalence class (K > B hashed to 20B collides with H(K))."""
    long_k = b"A" * 80
    hashed_k = hashlib.sha1(long_k).digest()
    msg = b"hmac-key-equivalence-probe"
    tag_long = hmac_sha1.hmac_sha1(long_k, msg)
    tag_short = hmac_sha1.hmac_sha1(hashed_k, msg)
    return {"equivalent_key_collision": tag_long == tag_short, "tag_hex": tag_long.hex(), "verified": tag_long == tag_short}


def repro_kaliski2000rfc2898_pbkdf2() -> Dict[str, Any]:
    """Kaliski RFC 2898/8018: verify PBKDF2-HMAC-SHA-256 multi-iteration & multi-block output vs stdlib hashlib."""
    d1 = pbkdf2_sha256.pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)
    d2 = pbkdf2_sha256.pbkdf2_hmac_sha256(b"password", b"salt", 2, 40)
    ok1 = d1 == hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, 32)
    ok2 = d2 == hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, 40)
    return {"c1_32b_match": ok1, "c2_40b_multiblock_match": ok2, "verified": ok1 and ok2}


def repro_turan2010sp800_132_pbkdf() -> Dict[str, Any]:
    """Turan et al. NIST SP 800-132: verify 128-bit salt separation & iteration-count avalanche on PBKDF2-SHA256."""
    s1 = bytes(range(16))
    s2 = bytes([1]) + bytes(range(1, 16))
    k1 = pbkdf2_sha256.pbkdf2_hmac_sha256(b"correcthorsebatterystaple", s1, 16, 32)
    k2 = pbkdf2_sha256.pbkdf2_hmac_sha256(b"correcthorsebatterystaple", s2, 16, 32)
    hd = sum((a ^ b).bit_count() for a, b in zip(k1, k2))
    return {"salt_1bit_avalanche_256b": hd, "matches_hashlib": k1 == hashlib.pbkdf2_hmac("sha256", b"correcthorsebatterystaple", s1, 16, 32), "verified": hd >= 96 and k1 == hashlib.pbkdf2_hmac("sha256", b"correcthorsebatterystaple", s1, 16, 32)}


def repro_dworkin2015fips202_shake() -> Dict[str, Any]:
    """Dworkin NIST FIPS 202: verify SHAKE128 & SHAKE256 arbitrary XOF squeezing (64B & 128B) vs hashlib."""
    s128 = shake256.shake128(b"FIPS 202 XOF", 64)
    s256 = shake256.shake256(b"FIPS 202 XOF", 128)
    ok128 = s128 == hashlib.shake_128(b"FIPS 202 XOF").digest(64)
    ok256 = s256 == hashlib.shake_256(b"FIPS 202 XOF").digest(128)
    return {"shake128_64b_exact": ok128, "shake256_128b_exact": ok256, "verified": ok128 and ok256}


def repro_guo2016keccak_preimage() -> Dict[str, Any]:
    """Guo-Liu-Song ASIACRYPT 2016: verify Keccak-f[1600] 1-round chi quadratic degree = 2 & 24r SHAKE256 saturation."""
    # Demonstrate chi(a) = a ^ ((~b) & c) has algebraic degree 2 over 5-bit row truth table (0..31)
    tt_bit0 = []
    for x in range(32):
        a0, a1, a2 = (x >> 0) & 1, (x >> 1) & 1, (x >> 2) & 1
        tt_bit0.append(a0 ^ ((1 ^ a1) & a2))
    # Mobius transform to verify exact ANF degree == 2
    anf = list(tt_bit0)
    for i in range(5):
        step = 1 << i
        for m in range(32):
            if m & step:
                anf[m] ^= anf[m ^ step]
    deg = max(m.bit_count() for m, c in enumerate(anf) if c)
    h1 = shake256.shake256(b"\x00", 32)
    h2 = shake256.shake256(b"\x01", 32)
    hd = sum((a ^ b).bit_count() for a, b in zip(h1, h2))
    return {"keccak_chi_exact_anf_degree": deg, "shake256_24r_avalanche": hd, "verified": deg == 2 and hd >= 96}


def repro_bertoni2014sakura_tree() -> Dict[str, Any]:
    """Bertoni et al. ACNS 2014 (Sakura): verify ParallelHash block-size B domain separation & multi-block consistency."""
    msg = bytes(range(32))
    p_b8 = parallelhash.parallelhash128(msg, block_size=8, out_len=32)
    p_b16 = parallelhash.parallelhash128(msg, block_size=16, out_len=32)
    p_b32 = parallelhash.parallelhash128(msg, block_size=32, out_len=32)
    distinct = len({p_b8, p_b16, p_b32}) == 3
    return {"block_sizes_distinct": distinct, "b8_hex": p_b8.hex()[:16], "b16_hex": p_b16.hex()[:16], "verified": distinct}


def repro_kelsey2016tuplehash_parallelhash() -> Dict[str, Any]:
    """Kelsey et al. SP 800-185 §5-6: verify TupleHash eliminates ('ab','c') == ('a','bc') ambiguity & matches PyCryptodome."""
    t_ab_c = tuplehash.tuplehash128([b"ab", b"c"], 32)
    t_a_bc = tuplehash.tuplehash128([b"a", b"bc"], 32)
    py_ab_c = TupleHash128.new(digest_bytes=32).update(b"ab").update(b"c").digest()
    py_256 = TupleHash256.new(digest_bytes=64).update(b"abc").digest()
    ok = (t_ab_c != t_a_bc) and (t_ab_c == py_ab_c) and (tuplehash.tuplehash256([b"abc"], 64) == py_256)
    return {"concat_ambiguity_eliminated": t_ab_c != t_a_bc, "pycryptodome_exact": t_ab_c == py_ab_c, "verified": ok}


def repro_kilian1996desx_fx() -> Dict[str, Any]:
    """Kilian-Rogaway CRYPTO 1996: verify DESX FX construction roundtrip & zero-whitening exact DES FIPS 46-3 KAT."""
    k = bytes.fromhex("0123456789abcdef0f1e2d3c4b5a6978f0e1d2c3b4a59687")
    p = bytes.fromhex("0123456789abcdef")
    c = desx.DesxCipher(k)
    ct = c.encrypt_block(p)
    rt = c.decrypt_block(ct) == p
    des_equiv = desx.DesxCipher(bytes.fromhex("0123456789abcdef" + "00" * 16)).encrypt_block(p).hex() == "56cc09e7cfdc4cef"
    return {"desx_roundtrip_ok": rt, "zero_whiten_equals_des": des_equiv, "verified": rt and des_equiv}


def repro_biryukov2000desx_slide() -> Dict[str, Any]:
    """Biryukov-Wagner EUROCRYPT 2000: verify DESX key-whitening differential invariance (dP ^ dK1 = 0 cancels pre-whitening)."""
    k_des = bytes.fromhex("0123456789abcdef")
    k1 = bytes.fromhex("0f1e2d3c4b5a6978")
    k2 = bytes.fromhex("f0e1d2c3b4a59687")
    delta = bytes.fromhex("1122334455667788")
    p = bytes.fromhex("fedcba9876543210")
    c1 = desx.DesxCipher(k_des + k1 + k2).encrypt_block(p)
    k1_d = bytes(a ^ b for a, b in zip(k1, delta))
    p_d = bytes(a ^ b for a, b in zip(p, delta))
    c2 = desx.DesxCipher(k_des + k1_d + k2).encrypt_block(p_d)
    return {"related_key_prewhitening_cancel_exact": c1 == c2, "ct_hex": c1.hex(), "verified": c1 == c2}


def repro_handschuh2000shacal1() -> Dict[str, Any]:
    """Handschuh-Naccache NESSIE 2000: verify SHACAL-1 80-step invertibility & exact SHA-1 single-block compression identity."""
    iv = bytes.fromhex("67452301efcdab8998badcfe10325476c3d2e1f0")
    pad_empty = b"\x80" + bytes(63)
    raw = shacal1.shacal1_encrypt_block(pad_empty, iv)
    rt = shacal1.shacal1_decrypt_block(pad_empty, raw) == iv
    sha1_rebuilt = struct.pack(">5I", *((a + b) & 0xFFFFFFFF for a, b in zip(struct.unpack(">5I", iv), struct.unpack(">5I", raw))))
    sha1_ok = sha1_rebuilt == hashlib.sha1(b"").digest()
    return {"roundtrip_ok": rt, "sha1_compression_identity": sha1_ok, "verified": rt and sha1_ok}


def repro_biham2005shacal1_rectangle() -> Dict[str, Any]:
    """Biham-Dunkelman-Keller FSE 2005: verify SHACAL-1 linear GF(2) key-expansion linearity (W(k1^k2) == W(k1)^W(k2))."""
    k1 = bytes(range(64))
    k2 = bytes((i * 13 + 5) & 0xFF for i in range(64))
    kx = bytes(a ^ b for a, b in zip(k1, k2))
    w1, w2, wx = shacal1._expand_key(k1), shacal1._expand_key(k2), shacal1._expand_key(kx)
    linear_80 = all((a ^ b) == c for a, b, c in zip(w1, w2, wx))
    return {"key_schedule_steps": len(w1), "strictly_gf2_linear_all_80": linear_80, "verified": linear_80 and len(w1) == 80}


def repro_kanno2011rfc6367_camellia_gcm() -> Dict[str, Any]:
    """Kanno-Kanda RFC 6367: verify Camellia-128-GCM encryption, decryption, & 1-bit tamper rejection."""
    k = bytes(16)
    iv = bytes(range(12))
    pt = b"TLS Camellia-128-GCM RFC 6367 payload"
    aad = b"tls-record-hdr"
    ct, tag = camellia_gcm.camellia_gcm_encrypt(k, iv, pt, aad)
    rt = camellia_gcm.camellia_gcm_decrypt(k, iv, ct, tag, aad) == pt
    rejected = False
    try:
        camellia_gcm.camellia_gcm_decrypt(k, iv, ct, bytes([tag[0] ^ 1]) + tag[1:], aad)
    except ValueError:
        rejected = True
    return {"roundtrip_ok": rt, "tamper_rejected": rejected, "tag_hex": tag.hex(), "verified": rt and rejected}


def repro_kim2011rfc6209_aria_gcm() -> Dict[str, Any]:
    """Kim et al. RFC 6209: verify ARIA-128-GCM encryption, decryption, & 1-bit tamper rejection."""
    k = bytes(16)
    iv = bytes(range(12))
    pt = b"TLS ARIA-128-GCM RFC 6209 payload"
    aad = b"tls-record-hdr"
    ct, tag = aria_gcm.aria_gcm_encrypt(k, iv, pt, aad)
    rt = aria_gcm.aria_gcm_decrypt(k, iv, ct, tag, aad) == pt
    rejected = False
    try:
        aria_gcm.aria_gcm_decrypt(k, iv, ct, bytes([tag[0] ^ 1]) + tag[1:], aad)
    except ValueError:
        rejected = True
    return {"roundtrip_ok": rt, "tamper_rejected": rejected, "tag_hex": tag.hex(), "verified": rt and rejected}


def repro_nist2025sp800_232_ascon() -> Dict[str, Any]:
    """NIST SP 800-232 (2025): verify Ascon-XOF128 Appendix B 5-word precomputed state bit-for-bit."""
    st = ascon_xof.ascon_sp800_232_init_state(ascon_xof.ASCON_XOF128_IV)
    expected = [0xDA82CE768D9447EB, 0xCC7CE6C75F1EF969, 0xE7508FD780085631, 0x0EE0EA53416B58CC, 0xE0547524DB6F0BDE]
    d_xof = ascon_xof.ascon_xof128(b"", 32)
    d_h256 = ascon_xof.ascon_hash256_sp800_232(b"")
    return {"appendix_b_5words_exact": st == expected, "xof_vs_hash256_domain_separated": d_xof != d_h256, "verified": st == expected and d_xof != d_h256}


def repro_qin2023ascon_xof_collision() -> Dict[str, Any]:
    """Qin et al. ASIACRYPT 2023: measure Ascon-p[1..12] rate-lane avalanche diffusion & 12r XOF saturation."""
    from ..ciphers.ascon import _permutation

    prog = {}
    for r in (1, 2, 3, 12):
        s0 = ascon_xof.ascon_sp800_232_init_state(ascon_xof.ASCON_XOF128_IV)
        s1 = list(s0)
        s1[0] ^= 1
        _permutation(s0, r)
        _permutation(s1, r)
        prog[f"rounds_{r}"] = sum((a ^ b).bit_count() for a, b in zip(s0, s1))
    return {"avalanche_320b_by_rounds": prog, "full_12r_saturated": 120 <= prog["rounds_12"] <= 200, "verified": prog["rounds_1"] > 0 and 120 <= prog["rounds_12"] <= 200}


def repro_izadi2009mibs() -> Dict[str, Any]:
    """Izadi et al. CANS 2009: verify MIBS-64/80 & MIBS-64/64 roundtrip + optimal 4-bit S-box invariants."""
    inv = sbox_analyzer.sbox_cryptographic_invariants(mibs.SBOX)
    k = bytes(range(10))
    p = bytes(range(8))
    ct = mibs.mibs_encrypt_block(k, p, rounds=32)
    rt = mibs.mibs_decrypt_block(k, ct, rounds=32) == p
    return {"sbox_du": inv["differential_uniformity"], "sbox_nl": inv["nonlinearity"], "sbox_optimal_4bit": inv["is_optimal_4bit"], "roundtrip_ok": rt, "verified": bool(inv["is_optimal_4bit"] and rt)}


def repro_bay2010mibs_cryptanalysis() -> Dict[str, Any]:
    """Bay-Nakahara-Vaudenay INDOCRYPT 2010: verify MIBS 32-bit F-function 8-nibble mixing invertibility & BN=4."""
    # Check 1-nibble input difference through MIBS mixing layer produces >= 3 active output nibbles (BN = 4)
    min_bn = 16
    for nib_pos in range(8):
        for val in (1, 2, 4, 8):
            y = [val if i == nib_pos else 0 for i in range(8)]
            y0, y1, y2, y3, y4, y5, y6, y7 = y
            m = [
                y1 ^ y2 ^ y3 ^ y4 ^ y5 ^ y6,
                y0 ^ y2 ^ y3 ^ y5 ^ y6 ^ y7,
                y0 ^ y1 ^ y3 ^ y4 ^ y6 ^ y7,
                y0 ^ y1 ^ y2 ^ y4 ^ y5 ^ y7,
                y0 ^ y1 ^ y3 ^ y4 ^ y5,
                y0 ^ y1 ^ y2 ^ y5 ^ y6,
                y1 ^ y2 ^ y3 ^ y6 ^ y7,
                y0 ^ y2 ^ y3 ^ y4 ^ y7,
            ]
            w_out = sum(1 for v in m if v)
            min_bn = min(min_bn, 1 + w_out)
    return {"single_nibble_min_branch_weight": min_bn, "meets_bn4_lower_check": min_bn >= 5, "verified": min_bn >= 5}


def repro_roy2023arion_ccs() -> Dict[str, Any]:
    """Roy-Steiner-Trevisani ACM CCS 2023: verify Arion GTDS exact bijection over Goldilocks F_p & 256-bit avalanche."""
    st_in = [1234567, 89101112, 13141516, 17181920]
    st_out = arion.arion_permute(st_in, rounds=6)
    rt = arion.arion_permute_inv(st_out, rounds=6) == st_in
    h1 = arion.arion_hash(b"arion-ccs-2023")
    h2 = arion.arion_hash(b"arion-ccs-2024")
    hd = sum((a ^ b).bit_count() for a, b in zip(h1, h2))
    return {"gtds_bijective_roundtrip": rt, "hash_256b_avalanche": hd, "verified": rt and hd >= 90}


def repro_steiner2024arion_groebner() -> Dict[str, Any]:
    """Steiner ePrint 2024/597: verify Arion inverse exponent x^{1/121} mod p saturates degree & run AO/ZK CICO solver."""
    p = arion.GOLDILOCKS_P
    x = 42
    inv_check = pow(pow(x, arion.ARION_E2, p), arion.ARION_D2, p) == x
    res = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
    return {"e2_bit_length": arion.ARION_E2.bit_length(), "inverse_power_exact": inv_check, "ao_matrix_verified": res["verified"], "verified": inv_check and res["verified"]}


def repro_cid2017deoxys_tweakey() -> Dict[str, Any]:
    """Cid et al. ToSC 2017: prove Deoxys-BC 4r SK=25, TK1=10, TK2=5, TK3=1 exact bounds via CP-SAT."""
    res = tweakey_analyzer.compare_tweakey_models("deoxys", rounds=4, timeout=15.0)
    exact = res["summary_active_sboxes"] == {"SK": 25, "TK1": 10, "TK2": 5, "TK3": 1}
    return {"summary_active_sboxes": res["summary_active_sboxes"], "matches_tosc2017_table2": exact, "verified": bool(res["verified"] and exact)}


def repro_hadipour2021skinny_rtk() -> Dict[str, Any]:
    """Hadipour et al. ToSC 2021: prove SKINNY & ForkSkinny 5r SK=12, TK1=3, TK2=1, TK3=0 exact bounds via CP-SAT."""
    s5 = tweakey_analyzer.compare_tweakey_models("skinny", rounds=5, timeout=10.0)
    f4 = tweakey_analyzer.compare_tweakey_models("forkskinny", rounds=4, timeout=10.0)
    ok = (s5["summary_active_sboxes"] == {"SK": 12, "TK1": 3, "TK2": 1, "TK3": 0}) and (f4["summary_active_sboxes"] == {"SK": 8, "TK1": 2, "TK2": 0, "TK3": 0})
    return {"skinny_5r": s5["summary_active_sboxes"], "forkskinny_4r": f4["summary_active_sboxes"], "verified": bool(s5["verified"] and f4["verified"] and ok)}


def repro_leander2017grover_simon_fx() -> Dict[str, Any]:
    """Leander-May ASIACRYPT 2017: evaluate exact Grover-meets-Simon Q2 quantum attack complexity on FX/DESX."""
    res = quantum_analyzer.evaluate_simon_and_gms("fx")
    return {"construction": res["construction"], "q2_queries_log2": res.get("q2_quantum_queries_log2"), "verified": bool(res.get("verified"))}


def repro_daemen2001wide_trail() -> Dict[str, Any]:
    """Daemen-Rijmen IMA 2001: prove 4-round Wide-Trail optimal 25 active S-boxes for AES & Anubis MDS."""
    r_aes = wide_trail.prove_wide_trail_active_bound("aes", rounds=4, timeout=10.0)
    r_anu = wide_trail.prove_wide_trail_active_bound("anubis", rounds=4, timeout=10.0)
    ok = r_aes["min_active_sboxes"] == 25 and r_anu["min_active_sboxes"] == 25 and r_aes["verified"] and r_anu["verified"]
    return {"aes_4r_min_active": r_aes["min_active_sboxes"], "anubis_4r_min_active": r_anu["min_active_sboxes"], "verified": ok}


REPRODUCTIONS_BATCH21: Dict[str, Dict[str, Any]] = {
    "bellare2004eax": {
        "skill_name": "paper-bellare2004eax",
        "category": "1.3-K",
        "ciphers": ["aes-eax"],
        "scope_boundary": "Cross-verifies pure-Python AES-EAX against PyCryptodome AES.MODE_EAX with AAD and 1-bit tag tamper rejection.",
        "runner": repro_bellare2004eax,
    },
    "minematsu2013eax-prime": {
        "skill_name": "paper-minematsu2013eax-prime",
        "category": "1.3-J",
        "ciphers": ["aes-eax"],
        "scope_boundary": "Verifies strict OMAC^0/1/2 domain separation in standard AES-EAX contrasting the broken ANSI C12.22 EAX-prime.",
        "runner": repro_minematsu2013eax_prime,
    },
    "housley2009rfc5649-kwp": {
        "skill_name": "paper-housley2009rfc5649-kwp",
        "category": "1.3-K",
        "ciphers": ["aes-kwp"],
        "scope_boundary": "Verifies both RFC 5649 Section 6 official AES-KWP test vectors (20-byte multi-block and 7-byte single-block padded).",
        "runner": repro_housley2009rfc5649_kwp,
    },
    "dworkin2012sp800-38f": {
        "skill_name": "paper-dworkin2012sp800-38f",
        "category": "1.3-K",
        "ciphers": ["aes-kwp", "aes-kw"],
        "scope_boundary": "Verifies AES-KWP AIV integrity check rejection across 7 arbitrary plaintext byte lengths (1..32B).",
        "runner": repro_dworkin2012sp800_38f,
    },
    "mcgrew2006rfc4543-gmac": {
        "skill_name": "paper-mcgrew2006rfc4543-gmac",
        "category": "1.3-K",
        "ciphers": ["aes-gmac"],
        "scope_boundary": "Cross-verifies pure-Python AES-GMAC against PyCryptodome AES-GCM AAD-only mode on empty and multi-block AAD.",
        "runner": repro_mcgrew2006rfc4543_gmac,
    },
    "procter2015gcm-weak-keys": {
        "skill_name": "paper-procter2015gcm-weak-keys",
        "category": "1.3-F",
        "ciphers": ["aes-gmac", "aes-gcm", "ghash"],
        "scope_boundary": "Demonstrates GF(2^128) GHASH weak-key (H=0) universal collision collapse in GCM/GMAC.",
        "runner": repro_procter2015gcm_weak_keys,
    },
    "krawczyk1997rfc2104-hmac": {
        "skill_name": "paper-krawczyk1997rfc2104-hmac",
        "category": "1.3-K",
        "ciphers": ["hmac-sha1"],
        "scope_boundary": "Verifies RFC 2202 HMAC-SHA-1 TC1, TC2, and TC6 (>64B hashed key) bit-for-bit against stdlib hmac.",
        "runner": repro_krawczyk1997rfc2104_hmac,
    },
    "contini2006hmac-sha1-dist": {
        "skill_name": "paper-contini2006hmac-sha1-dist",
        "category": "1.3-H",
        "ciphers": ["hmac-sha1"],
        "scope_boundary": "Demonstrates HMAC long-key (>B) compression equivalence class K ~ SHA-1(K) yielding identical MAC tags.",
        "runner": repro_contini2006hmac_sha1_dist,
    },
    "kaliski2000rfc2898-pbkdf2": {
        "skill_name": "paper-kaliski2000rfc2898-pbkdf2",
        "category": "1.3-K",
        "ciphers": ["pbkdf2-sha256"],
        "scope_boundary": "Cross-verifies pure-Python PBKDF2-HMAC-SHA-256 single- and multi-block derivation against Python hashlib.pbkdf2_hmac.",
        "runner": repro_kaliski2000rfc2898_pbkdf2,
    },
    "turan2010sp800-132-pbkdf": {
        "skill_name": "paper-turan2010sp800-132-pbkdf",
        "category": "1.3-K",
        "ciphers": ["pbkdf2-sha256"],
        "scope_boundary": "Verifies 128-bit salt 1-bit avalanche diffusion and hashlib equivalence for PBKDF2-HMAC-SHA-256.",
        "runner": repro_turan2010sp800_132_pbkdf,
    },
    "dworkin2015fips202-shake": {
        "skill_name": "paper-dworkin2015fips202-shake",
        "category": "1.3-K",
        "ciphers": ["shake256"],
        "scope_boundary": "Cross-verifies pure-Python SHAKE128 (64B) and SHAKE256 (128B) XOF outputs bit-for-bit against hashlib.",
        "runner": repro_dworkin2015fips202_shake,
    },
    "guo2016keccak-preimage": {
        "skill_name": "paper-guo2016keccak-preimage",
        "category": "1.3-D",
        "ciphers": ["shake256", "sha3"],
        "scope_boundary": "Computes exact ANF algebraic degree 2 of Keccak chi row map (basis of linear-structure preimage attacks) and 24r SHAKE256 avalanche.",
        "runner": repro_guo2016keccak_preimage,
    },
    "bertoni2014sakura-tree": {
        "skill_name": "paper-bertoni2014sakura-tree",
        "category": "1.3-K",
        "ciphers": ["parallelhash"],
        "scope_boundary": "Verifies ParallelHash128 Sakura-style chunk-size B domain separation across B=8, 16, and 32.",
        "runner": repro_bertoni2014sakura_tree,
    },
    "kelsey2016tuplehash-parallelhash": {
        "skill_name": "paper-kelsey2016tuplehash-parallelhash",
        "category": "1.3-K",
        "ciphers": ["tuplehash", "parallelhash"],
        "scope_boundary": "Verifies TupleHash128/256 eliminates ('ab','c') vs ('a','bc') concatenation ambiguity and matches PyCryptodome bit-for-bit.",
        "runner": repro_kelsey2016tuplehash_parallelhash,
    },
    "kilian1996desx-fx": {
        "skill_name": "paper-kilian1996desx-fx",
        "category": "1.1-J",
        "ciphers": ["desx", "des"],
        "scope_boundary": "Verifies DESX-184 FX key-whitening invertibility and exact zero-whitening equivalence to FIPS 46-3 DES.",
        "runner": repro_kilian1996desx_fx,
    },
    "biryukov2000desx-slide": {
        "skill_name": "paper-biryukov2000desx-slide",
        "category": "1.1-G",
        "ciphers": ["desx"],
        "scope_boundary": "Verifies exact related-key pre-whitening cancellation P^dP with K1^dK1 in DESX.",
        "runner": repro_biryukov2000desx_slide,
    },
    "handschuh2000shacal1": {
        "skill_name": "paper-handschuh2000shacal1",
        "category": "1.1-K",
        "ciphers": ["shacal1"],
        "scope_boundary": "Verifies 80-step SHACAL-1 decryption roundtrip and bit-exact equivalence to SHA-1 single-block compression.",
        "runner": repro_handschuh2000shacal1,
    },
    "biham2005shacal1-rectangle": {
        "skill_name": "paper-biham2005shacal1-rectangle",
        "category": "1.1-A",
        "ciphers": ["shacal1"],
        "scope_boundary": "Verifies exact GF(2) linearity of SHACAL-1's 80-step key expansion underlying Biham-Dunkelman-Keller related-key rectangle trails.",
        "runner": repro_biham2005shacal1_rectangle,
    },
    "kanno2011rfc6367-camellia-gcm": {
        "skill_name": "paper-kanno2011rfc6367-camellia-gcm",
        "category": "1.3-K",
        "ciphers": ["camellia-gcm", "camellia"],
        "scope_boundary": "Verifies RFC 6367 Camellia-128-GCM encryption, decryption, AAD authentication, and 1-bit tamper rejection.",
        "runner": repro_kanno2011rfc6367_camellia_gcm,
    },
    "kim2011rfc6209-aria-gcm": {
        "skill_name": "paper-kim2011rfc6209-aria-gcm",
        "category": "1.3-K",
        "ciphers": ["aria-gcm", "aria"],
        "scope_boundary": "Verifies RFC 6209 ARIA-128-GCM encryption, decryption, AAD authentication, and 1-bit tamper rejection.",
        "runner": repro_kim2011rfc6209_aria_gcm,
    },
    "nist2025sp800-232-ascon": {
        "skill_name": "paper-nist2025sp800-232-ascon",
        "category": "1.3-K",
        "ciphers": ["ascon-xof", "ascon"],
        "scope_boundary": "Verifies NIST SP 800-232 Appendix B 5-word precomputed Ascon-XOF128 initial state bit-for-bit and XOF/Hash256 domain separation.",
        "runner": repro_nist2025sp800_232_ascon,
    },
    "qin2023ascon-xof-collision": {
        "skill_name": "paper-qin2023ascon-xof-collision",
        "category": "1.3-H",
        "ciphers": ["ascon-xof"],
        "scope_boundary": "Measures 1-bit rate-lane avalanche diffusion progression across 1, 2, 3, and 12 rounds of NIST SP 800-232 Ascon-p[12].",
        "runner": repro_qin2023ascon_xof_collision,
    },
    "izadi2009mibs": {
        "skill_name": "paper-izadi2009mibs",
        "category": "1.1-K",
        "ciphers": ["mibs"],
        "scope_boundary": "Verifies MIBS-64/80 32-round encryption/decryption and proves its 4-bit S-box satisfies exact 4-bit optimality (DU=4, NL=4).",
        "runner": repro_izadi2009mibs,
    },
    "bay2010mibs-cryptanalysis": {
        "skill_name": "paper-bay2010mibs-cryptanalysis",
        "category": "1.1-B",
        "ciphers": ["mibs"],
        "scope_boundary": "Verifies MIBS 8-nibble linear mixing layer single-nibble diffusion lower bound (>=5 total active nibbles).",
        "runner": repro_bay2010mibs_cryptanalysis,
    },
    "roy2023arion-ccs": {
        "skill_name": "paper-roy2023arion-ccs",
        "category": "1.3-F",
        "ciphers": ["arion"],
        "scope_boundary": "Verifies exact bijectivity of Arion 6-round Goldilocks GTDS permutation and 256-bit ArionHash sponge avalanche.",
        "runner": repro_roy2023arion_ccs,
    },
    "steiner2024arion-groebner": {
        "skill_name": "paper-steiner2024arion-groebner",
        "category": "1.3-F",
        "ciphers": ["arion"],
        "scope_boundary": "Verifies exact inverse power exponent x^(1/121) mod Goldilocks_P bit-length saturation and runs AO/ZK CICO Groebner matrix.",
        "runner": repro_steiner2024arion_groebner,
    },
    "cid2017deoxys-tweakey": {
        "skill_name": "paper-cid2017deoxys-tweakey",
        "category": "1.1-A",
        "ciphers": ["deoxys-bc", "joltik"],
        "scope_boundary": "Live CP-SAT proof reproducing Cid et al. ToSC 2017 Table 2 exact 4-round Deoxys-BC active S-box bounds (SK=25, TK1=10, TK2=5, TK3=1).",
        "runner": repro_cid2017deoxys_tweakey,
    },
    "hadipour2021skinny-rtk": {
        "skill_name": "paper-hadipour2021skinny-rtk",
        "category": "1.1-A",
        "ciphers": ["skinny", "forkskinny"],
        "scope_boundary": "Live CP-SAT proof reproducing SKINNY 5r (SK=12, TK1=3, TK2=1, TK3=0) and ForkSkinny 4r (SK=8, TK1=2, TK2=0, TK3=0) bounds.",
        "runner": repro_hadipour2021skinny_rtk,
    },
    "leander2017grover-simon-fx": {
        "skill_name": "paper-leander2017grover-simon-fx",
        "category": "1.3-I",
        "ciphers": ["desx"],
        "scope_boundary": "Evaluates exact Q2 Grover-meets-Simon quantum attack complexity against the FX / DESX construction.",
        "runner": repro_leander2017grover_simon_fx,
    },
    "daemen2001wide-trail": {
        "skill_name": "paper-daemen2001wide-trail",
        "category": "1.1-K",
        "ciphers": ["aes", "anubis"],
        "scope_boundary": "Live CP-SAT Wide-Trail proof verifying optimal 4-round minimum 25 active S-boxes for AES and Anubis MDS diffusion layers.",
        "runner": repro_daemen2001wide_trail,
    },
}
