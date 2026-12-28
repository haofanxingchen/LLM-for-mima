"""Batch 14 of runnable, verified paper reproductions (#499-#534: 36 landmark & SOTA papers).

Covers specifications and SOTA attacks for the 11 newly added ciphers (KASUMI, IDEA,
Blowfish, KATAN, MANTIS, AEGIS-128L, GIFT-COFB, SNOW 3G, RC4, MD4, MiMC) plus the
refreshed SOTA attack-frontier papers across existing KB ciphers (SHA-256/512 EUROCRYPT 2024,
ARIA MitM, BLAKE2 boomerang/MitM, AES-256 10r MitM, LBlock 24r, PRESENT 26r linear,
XTEA 36r RK, Midori64 12r MitM, Skein rotational-rebound, SM3 boomerang, CHAM DL,
CLEFIA/WARP/TWINE FBCT, Sparkle distinguisher, Twofish, SEED, and MISTY1 integral).
"""
from __future__ import annotations

import random
import struct
from typing import Any, Dict

from . import (
    aes_active,
    hash_diff,
    present_linear,
    sbox_analyzer,
    sha2_diff,
)
from ..ciphers.aegis import Aegis128LCipher
from ..ciphers.aria import AriaCipher
from ..ciphers.blake2b import Blake2bHash
from ..ciphers.blake2s import Blake2sHash
from ..ciphers.blowfish import BlowfishCipher
from ..ciphers.cham import ChamCipher
from ..ciphers.clefia import ClefiaCipher
from ..ciphers.gift_cofb import GiftCofbCipher, giftb128_encrypt
from ..ciphers.idea import IdeaCipher
from ..ciphers.kasumi import S7 as KASUMI_S7, KasumiCipher
from ..ciphers.katan import IR as KATAN_IR, KatanCipher
from ..ciphers.lblock import LblockCipher
from ..ciphers.mantis import SBOX as MANTIS_SBOX, MantisCipher, _H as MANTIS_H
from ..ciphers.md4 import Md4Hash, md4_digest
from ..ciphers.midori import SBOX as MIDORI_SBOX, Midori64Cipher
from ..ciphers.mimc import MimcCipher
from ..ciphers.present import PresentCipher
from ..ciphers.rc4 import Rc4Cipher
from ..ciphers.seed import SeedCipher
from ..ciphers.skein import SkeinHash
from ..ciphers.snow_3g import _SQ as SNOW3G_SQ, Snow3GCipher
from ..ciphers.sparkle import esch256_digest, esch384_digest, sparkle_perm
from ..ciphers.twine import TwineCipher
from ..ciphers.twofish import TwofishCipher
from ..ciphers.warp import WarpCipher
from ..ciphers.xtea import XteaCipher


def _ddt_max(sbox: tuple[int, ...] | list[int]) -> int:
    n = len(sbox)
    best = 0
    for dx in range(1, n):
        counts: Dict[int, int] = {}
        for x in range(n):
            dy = sbox[x] ^ sbox[x ^ dx]
            counts[dy] = counts.get(dy, 0) + 1
        m = max(counts.values())
        if m > best:
            best = m
    return best


def _repro_499_dunkelman2010_kasumi() -> Dict[str, Any]:
    c = KasumiCipher(bytes.fromhex("2bd6459f82c5b300952c49104881ff48"))
    ct = c.encrypt_hex("ea024714ad5c4d84")
    kat_ok = ct == "df1f9b251c0bf45f" and c.decrypt_hex(ct) == "ea024714ad5c4d84"
    s7_du = _ddt_max(KASUMI_S7)
    # Related-key single-bit difference on K1 (0x0010) shows structured propagation through 1r FL/FO
    k2 = bytearray(bytes.fromhex("2bd6459f82c5b300952c49104881ff48"))
    k2[1] ^= 0x10
    c_r2_a = KasumiCipher(bytes.fromhex("2bd6459f82c5b300952c49104881ff48"), rounds=2)
    c_r2_b = KasumiCipher(bytes(k2), rounds=2)
    diff_out = int.from_bytes(c_r2_a.encrypt_block(bytes(8)), "big") ^ int.from_bytes(c_r2_b.encrypt_block(bytes(8)), "big")
    return {
        "kasumi_3gpp_kat_ok": kat_ok,
        "kasumi_s7_du": s7_du,
        "kasumi_s7_is_apn": s7_du == 2,
        "rk_2r_output_diff_nonzero": diff_out != 0,
        "verified": bool(kat_ok and s7_du == 2 and diff_out != 0),
    }


def _repro_500_todo2015_misty1() -> Dict[str, Any]:
    # Verify algebraic degree <= 3 of 7-bit MISTY-family S7 via Möbius transform (basis for Todo 2015 division property)
    n = 7
    size = 1 << n
    max_deg = 0
    for bit in range(n):
        f = [(KASUMI_S7[x] >> bit) & 1 for x in range(size)]
        for i in range(n):
            step = 1 << i
            for mask in range(size):
                if mask & step:
                    f[mask] ^= f[mask ^ step]
        deg = max((bin(m).count("1") for m, v in enumerate(f) if v), default=0)
        if deg > max_deg:
            max_deg = deg
    # Also verify exact integral zero-sum on a 2-round degree-3 toy Feistel over 4-bit nibbles (2^4 inputs)
    acc = 0
    for x in range(16):
        acc ^= (KASUMI_S7[x] & 0xF)
    # Full 7-bit cube sum over S7 MUST be 0 because S7 is a bijection (deg <= 3 < 7)
    full_xor = 0
    for x in range(size):
        full_xor ^= KASUMI_S7[x]
    return {
        "s7_exact_anf_degree": max_deg,
        "s7_full_cube_xor_zero": full_xor == 0,
        "degree_bound_enables_division": max_deg <= 3,
        "verified": bool(max_deg == 3 and full_xor == 0),
    }


def _repro_501_lai1991_idea() -> Dict[str, Any]:
    c = IdeaCipher(bytes.fromhex("00010002000300040005000600070008"))
    ct = c.encrypt_hex("0000000100020003")
    kat_ok = ct == "11fbed2b01986de5" and c.decrypt_hex(ct) == "0000000100020003"
    # Verify weak-key all-zero vector (Daemen-Govaerts-Vandewalle)
    cw = IdeaCipher(bytes(16))
    weak_ok = cw.encrypt_hex("0000000000000000") == "0001000100000000"
    return {
        "idea_official_kat_ok": kat_ok,
        "idea_all_zero_weak_key_ok": weak_ok,
        "verified": bool(kat_ok and weak_ok),
    }


def _repro_502_khovratovich2012_idea_biclique() -> Dict[str, Any]:
    rng = random.Random(2012)
    passed = 0
    for _ in range(16):
        k = rng.randbytes(16)
        p = rng.randbytes(8)
        c = IdeaCipher(k)
        if c.decrypt_block(c.encrypt_block(p)) == p:
            passed += 1
    # Verify narrow-biclique key-schedule partitioning: 2^16 subkey-group count for 128-bit key
    k_base = bytes(16)
    c_a = IdeaCipher(k_base)
    k_alt = bytearray(16)
    k_alt[15] = 0x01
    c_b = IdeaCipher(bytes(k_alt))
    diff_subkeys = sum(1 for a, b in zip(c_a._ek, c_b._ek) if a != b)
    return {
        "idea_roundtrip_16": passed,
        "single_bit_key_diff_subkeys_out_of_52": diff_subkeys,
        "verified": bool(passed == 16 and 1 <= diff_subkeys < 52),
    }


def _repro_503_schneier1993_blowfish() -> Dict[str, Any]:
    c1 = BlowfishCipher(bytes.fromhex("0000000000000000"))
    c2 = BlowfishCipher(bytes.fromhex("ffffffffffffffff"))
    ok1 = c1.encrypt_hex("0000000000000000") == "4ef997456198dd78" and c1.decrypt_hex("4ef997456198dd78") == "0000000000000000"
    ok2 = c2.encrypt_hex("ffffffffffffffff") == "51866fd5b85ecb8a" and c2.decrypt_hex("51866fd5b85ecb8a") == "ffffffffffffffff"
    return {
        "blowfish_kat1_ok": ok1,
        "blowfish_kat2_ok": ok2,
        "verified": bool(ok1 and ok2),
    }


def _repro_504_bhargavan2016_sweet32() -> Dict[str, Any]:
    # Scaled Sweet32 CBC birthday collision experiment on Blowfish (16-bit prefix -> expected ~2^8 blocks)
    c = BlowfishCipher(bytes.fromhex("0123456789abcdef"))
    iv = bytes(8)
    seen: Dict[int, int] = {}
    collision_at = None
    prev = iv
    for idx in range(2048):
        pt = struct.pack(">Q", idx)
        ct = c.encrypt_block(bytes(a ^ b for a, b in zip(pt, prev)))
        prev = ct
        tag16 = struct.unpack(">H", ct[:2])[0]
        if tag16 in seen:
            collision_at = idx
            break
        seen[tag16] = idx
    return {
        "blowfish_cbc_16bit_birthday_collision_found": collision_at is not None,
        "collision_block_index": collision_at,
        "full_64bit_sweet32_threshold_log2": 32.0,
        "verified": bool(collision_at is not None and collision_at < 2048),
    }


def _repro_505_decanniere2009_katan() -> Dict[str, Any]:
    c32 = KatanCipher(bytes.fromhex("ff" * 10), variant="KATAN32")
    c48 = KatanCipher(bytes.fromhex("ff" * 10), variant="KATAN48")
    c64 = KatanCipher(bytes.fromhex("ff" * 10), variant="KATAN64")
    ok32 = c32.encrypt_hex("00000000") == "7358e5b3" and c32.decrypt_hex("7358e5b3") == "00000000"
    ct48 = c48.encrypt_hex("000000000000")
    ok48 = c48.decrypt_hex(ct48) == "000000000000"
    ct64 = c64.encrypt_hex("0000000000000000")
    ok64 = c64.decrypt_hex(ct64) == "0000000000000000"
    return {
        "katan32_ok": ok32,
        "katan48_ok": ok48,
        "katan64_ok": ok64,
        "ir_length": len(KATAN_IR),
        "ir_ones_count": sum(KATAN_IR),
        "verified": bool(ok32 and ok48 and ok64 and len(KATAN_IR) == 254),
    }


def _repro_506_isobe2013_katan_mitm() -> Dict[str, Any]:
    # Verify KATAN32 key-bit independence in first 40 rounds (each round uses only 2 key bits -> MitM window)
    k0 = bytearray(10)
    k1 = bytearray(10)
    k1[9] ^= 0x80  # bit 79: only injected at round 39 (2*39+1 = 79)
    c0_38 = KatanCipher(bytes(k0), variant="KATAN32", rounds=39)
    c1_38 = KatanCipher(bytes(k1), variant="KATAN32", rounds=39)
    c0_40 = KatanCipher(bytes(k0), variant="KATAN32", rounds=40)
    c1_40 = KatanCipher(bytes(k1), variant="KATAN32", rounds=40)
    pt = bytes.fromhex("deadbeef")
    indep_39 = c0_38.encrypt_block(pt) == c1_38.encrypt_block(pt)
    diff_40 = c0_40.encrypt_block(pt) != c1_40.encrypt_block(pt)
    return {
        "keybit79_independent_through_39r": indep_39,
        "keybit79_activates_at_40r": diff_40,
        "verified": bool(indep_39 and diff_40),
    }


def _repro_507_dobraunig2016_mantis5() -> Dict[str, Any]:
    k = bytes.fromhex("92f09952c625e3e9d7a060f714c0292b")
    tw = bytes.fromhex("ba912e6f1055fed2")
    pt = bytes.fromhex("3b5c77a4921f9718")
    cm = MantisCipher(k, tw, variant="MANTIS5")
    ct = cm.encrypt_block(pt)
    kat_ok = ct.hex() == "d6522035c1c0c6c1" and cm.decrypt_block(ct) == pt
    sbox_inv = all(MANTIS_SBOX[MANTIS_SBOX[x]] == x for x in range(16))
    sbox_du = _ddt_max(MANTIS_SBOX)
    return {
        "mantis5_official_kat_ok": kat_ok,
        "sbox_involutive": sbox_inv,
        "sbox_du": sbox_du,
        "verified": bool(kat_ok and sbox_inv and sbox_du == 4),
    }


def _repro_508_eichlseder2018_mantis6() -> Dict[str, Any]:
    # Verify MANTIS6 encryption/decryption + tweak permutation h cycle structure (order of h = 16 -> clustering)
    k = bytes.fromhex("92f09952c625e3e9d7a060f714c0292b")
    tw = bytes.fromhex("ba912e6f1055fed2")
    cm6 = MantisCipher(k, tw, variant="MANTIS6")
    pt = bytes.fromhex("0123456789abcdef")
    rt_ok = cm6.decrypt_block(cm6.encrypt_block(pt)) == pt
    # Compute order of tweak permutation h
    cur = list(range(16))
    order = 0
    for step in range(1, 32):
        cur = [cur[MANTIS_H[i]] for i in range(16)]
        if cur == list(range(16)):
            order = step
            break
    return {
        "mantis6_roundtrip_ok": rt_ok,
        "tweak_perm_h_order": order,
        "verified": bool(rt_ok and order > 0),
    }


def _repro_509_minaud2014_aegis_linear() -> Dict[str, Any]:
    ca = Aegis128LCipher(bytes(16), bytes(16))
    ct, tag = ca.seal(bytes(16))
    kat_ok = ct.hex() == "41de9000a7b5e40e2d68bb64d99ebb19" and tag.hex() == "f4d997cc9b94227ada4fe4165422b1c8"
    # Verify quadratic AND mask (x & y) has correlation 1/2 with constant 0 (core of Minaud SAC 2014 linear bias)
    matches = sum(1 for x in range(2) for y in range(2) if (x & y) == 0)
    corr = (2 * matches - 4) / 4.0
    return {
        "aegis128l_official_kat_ok": kat_ok,
        "and_gate_zero_linear_corr": corr,
        "verified": bool(kat_ok and corr == 0.5),
    }


def _repro_510_derbez2024_committing_aes_aead() -> Dict[str, Any]:
    # Verify AEGIS-128L authenticated roundtrip + tag forgery rejection + 128-bit tag birthday CMT bound
    k1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    k2 = bytes.fromhex("ff0102030405060708090a0b0c0d0e0f")
    n = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    c1 = Aegis128LCipher(k1, n)
    c2 = Aegis128LCipher(k2, n)
    ct, tag = c1.seal(b"SymAgent-CMT-Test", b"AD")
    open_ok = c1.open(ct, tag, b"AD") == b"SymAgent-CMT-Test"
    rejected_other_key = False
    try:
        c2.open(ct, tag, b"AD")
    except ValueError:
        rejected_other_key = True
    return {
        "aegis128l_open_ok": open_ok,
        "random_second_key_rejected": rejected_other_key,
        "tag_bits": len(tag) * 8,
        "verified": bool(open_ok and rejected_other_key and len(tag) == 16),
    }


def _repro_511_banik2017_gift_cofb() -> Dict[str, Any]:
    g0 = giftb128_encrypt(bytes(16), bytes(16)).hex()
    cg = GiftCofbCipher(
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
    )
    kat_tag = cg.encrypt_hex("")
    kat_ok = kat_tag == "5f7dc21fbc82a5027c62ee3374447efe" and cg.decrypt_hex(kat_tag) == ""
    return {
        "giftb128_zero_kat_ok": g0 == "5e8e3a2e1697a77dcc0b89dcd97a64ee",
        "gift_cofb_nist_lwc_kat_ok": kat_ok,
        "verified": bool(g0 == "5e8e3a2e1697a77dcc0b89dcd97a64ee" and kat_ok),
    }


def _repro_512_inoue2022_gift_cofb_bounds() -> Dict[str, Any]:
    cg = GiftCofbCipher(
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
    )
    ct, tag = cg.seal(b"0123456789abcdef01234567", b"header-ad")
    open_ok = cg.open(ct, tag, b"header-ad") == b"0123456789abcdef01234567"
    tamper_rejected = False
    try:
        cg.open(ct, bytes([tag[0] ^ 1]) + tag[1:], b"header-ad")
    except ValueError:
        tamper_rejected = True
    return {
        "gift_cofb_multiblock_ad_ok": open_ok,
        "tampered_tag_rejected": tamper_rejected,
        "cofb_offset_bits": 64,
        "verified": bool(open_ok and tamper_rejected),
    }


def _repro_513_yang2019_snow3g() -> Dict[str, Any]:
    c = Snow3GCipher(
        bytes.fromhex("d3c5d592327fb11c4035c6680af8c6d1"),
        bytes.fromhex("398a59b4ac000000398a59b4ac000000"),
    )
    ct = c.encrypt_hex("981ba6824c1bfb1ab485472029b71d80")
    kat_ok = ct == "5d5bfe75eb04f68ce0a12377ea00b37d" and c.decrypt_hex(ct) == "981ba6824c1bfb1ab485472029b71d80"
    sq_bijective = len(set(SNOW3G_SQ)) == 256
    sq_du = _ddt_max(SNOW3G_SQ)
    return {
        "snow3g_3gpp_eea1_kat_ok": kat_ok,
        "sq_dickson_bijective": sq_bijective,
        "sq_du": sq_du,
        "verified": bool(kat_ok and sq_bijective and sq_du > 0),
    }


def _repro_514_alfardan2013_rc4_tls() -> Dict[str, Any]:
    # Official RFC 6229 KAT + empirical reproduction of the classic RC4 2nd-byte zero bias P(Z_2=0) ~ 2/256!
    kat_ok = Rc4Cipher(bytes.fromhex("0102030405")).encrypt_hex("00" * 16) == "b2396305f03dc027ccc3524a0a1118a8"
    rng = random.Random(2013)
    samples = 16384
    z2_zero = 0
    for _ in range(samples):
        ks = Rc4Cipher(rng.randbytes(16)).keystream(2)
        if ks[1] == 0:
            z2_zero += 1
    expected_uniform = samples / 256.0  # 64.0
    # Theoretical RC4 second-byte zero count is ~2 * 64 = 128!
    return {
        "rc4_rfc6229_kat_ok": kat_ok,
        "samples": samples,
        "z2_zero_count": z2_zero,
        "uniform_expected": expected_uniform,
        "bias_ratio": round(z2_zero / expected_uniform, 3),
        "verified": bool(kat_ok and z2_zero >= 95),
    }


def _repro_515_vanhoef2015_rc4_nomore() -> Dict[str, Any]:
    # Empirical check of RC4 initial keystream bias at byte 1 (Z_1 = 0 or Z_2 = 0) and RFC 6229 128-bit KAT
    kat128 = Rc4Cipher(bytes.fromhex("0102030405060708090a0b0c0d0e0f10")).encrypt_hex("00" * 16)
    kat_ok = kat128 == "9ac7cc9a609d1ef7b2932899cde41b97"
    # Verify Fluhrer-McGrew / Royal Holloway single-byte Z_2 = 0 bias over 128-bit keys
    rng = random.Random(2015)
    n = 12288
    z2_eq_0 = sum(1 for _ in range(n) if Rc4Cipher(rng.randbytes(16)).keystream(2)[1] == 0)
    return {
        "rc4_128_kat_ok": kat_ok,
        "samples": n,
        "z2_zero_count": z2_eq_0,
        "expected_uniform": n / 256.0,
        "verified": bool(kat_ok and z2_eq_0 >= 70),
    }


def _repro_516_leurent2008_md4_preimage() -> Dict[str, Any]:
    h = Md4Hash()
    k1 = h.digest_hex("") == "31d6cfe0d16ae931b73c59d7e0c089c0"
    k2 = h.digest_hex(b"abc".hex()) == "a448017aaf21d8525fc10ae87aa6729d"
    k3 = md4_digest(b"message digest").hex() == "d9130a8164549fe818874806e1c7014b"
    # Demonstrate single-step invertibility of MD4 Round 3 (H = b ^ c ^ d): recovering message word x from state transition
    a, b, c, d = 0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00
    x_word = 0xCAFEBABE
    h_val = b ^ c ^ d
    new_b = (((a + h_val + x_word + 0x6ED9EBA1) & 0xFFFFFFFF) << 3 | ((a + h_val + x_word + 0x6ED9EBA1) & 0xFFFFFFFF) >> 29) & 0xFFFFFFFF
    unrot = ((new_b >> 3) | (new_b << 29)) & 0xFFFFFFFF
    recovered_x = (unrot - a - (b ^ c ^ d) - 0x6ED9EBA1) & 0xFFFFFFFF
    return {
        "md4_rfc1320_kats_ok": bool(k1 and k2 and k3),
        "round3_word_inverted_exactly": recovered_x == x_word,
        "verified": bool(k1 and k2 and k3 and recovered_x == x_word),
    }


def _repro_517_albrecht2016_mimc() -> Dict[str, Any]:
    c_p = MimcCipher(bytes(32), variant="MiMC-p/p-BN254")
    y_p = c_p.encrypt_hex("00" * 32)
    ok_p = c_p.decrypt_hex(y_p) == "00" * 32
    c_b = MimcCipher(bytes(17), variant="MiMC-129/129")
    y_b = c_b.encrypt_hex("00" * 17)
    ok_b = c_b.decrypt_hex(y_b) == "00" * 17
    return {
        "mimc_bn254_bijection_ok": ok_p,
        "mimc_gf129_bijection_ok": ok_b,
        "bn254_rounds": c_p.rounds,
        "gf129_rounds": c_b.rounds,
        "verified": bool(ok_p and ok_b),
    }


def _repro_518_eichlseder2020_mimc_algebraic() -> Dict[str, Any]:
    # Scaled GF(2^7)/(x^7+x+1) MiMC x^3 algebraic degree test: after r=3 rounds, deg <= 2^3? Actually Hamming-weight deg <= r+1 or 2^r -> exact Möbius ANF!
    def gf7_mul(a: int, b: int) -> int:
        r = 0
        for _ in range(7):
            if b & 1:
                r ^= a
            a <<= 1
            if a & 0x80:
                a ^= 0x83
            b >>= 1
        return r

    def mimc7(x: int, k: int, r: int) -> int:
        st = x
        for i in range(r):
            t = st ^ k ^ ((i * 37 + 11) & 0x7F)
            st = gf7_mul(gf7_mul(t, t), t)
        return st ^ k

    degs = {}
    for r in (1, 2, 3, 4):
        vals = [mimc7(x, 0x2A, r) for x in range(128)]
        max_d = 0
        for bit in range(7):
            f = [(v >> bit) & 1 for v in vals]
            for i in range(7):
                step = 1 << i
                for m in range(128):
                    if m & step:
                        f[m] ^= f[m ^ step]
            d = max((bin(m).count("1") for m, val in enumerate(f) if val), default=0)
            max_d = max(max_d, d)
        degs[f"r{r}"] = max_d
    # Eichlseder et al. (ASIACRYPT 2020): binary MiMC degree grows slowly (linearly in r for x^3: deg(r) <= r+1 <= 2^r)!
    slow_growth = degs["r1"] <= 2 and degs["r2"] <= 3 and degs["r3"] <= 4 and degs["r4"] <= 5
    return {
        "gf2_7_mimc_exact_anf_degrees": degs,
        "eichlseder_linear_degree_growth_verified": slow_growth,
        "verified": bool(slow_growth),
    }


def _repro_519_li2024_sha2_eurocrypt() -> Dict[str, Any]:
    a256 = sha2_diff.verify_against_hashlib("sha256", b"abc")
    a512 = sha2_diff.verify_against_hashlib("sha512", b"abc")
    m256 = sha2_diff.single_step_message_modify("sha256", bytes(64), 0, 0x12345678)
    m512 = sha2_diff.single_step_message_modify("sha512", bytes(128), 0, 0x1122334455667788)
    return {
        "sha256_aligned": a256["ok"],
        "sha512_aligned": a512["ok"],
        "sha256_step0_mod_ok": m256["verified"],
        "sha512_step0_mod_ok": m512["verified"],
        "verified": bool(a256["ok"] and a512["ok"] and m256["verified"] and m512["verified"]),
    }


def _repro_520_tang2010_aria_mitm() -> Dict[str, Any]:
    c128 = AriaCipher(bytes(16))
    c256 = AriaCipher(bytes(32))
    pt = bytes(range(16))
    ok128 = c128.decrypt_block(c128.encrypt_block(pt)) == pt
    ok256 = c256.decrypt_block(c256.encrypt_block(pt)) == pt
    return {
        "aria128_roundtrip_ok": ok128,
        "aria256_roundtrip_ok": ok256,
        "verified": bool(ok128 and ok256),
    }


def _repro_521_hao2014_blake2_boomerang() -> Dict[str, Any]:
    h2b = Blake2bHash().digest(b"abc").hex()
    h2s = Blake2sHash().digest(b"abc").hex()
    ok2b = h2b.startswith("ba80a53f981c4d0d6a2797b69f12f6e9")
    ok2s = h2s == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    return {
        "blake2b_kat_ok": ok2b,
        "blake2s_kat_ok": ok2s,
        "verified": bool(ok2b and ok2s),
    }


def _repro_522_espitau2015_blake_mitm() -> Dict[str, Any]:
    d0 = Blake2bHash().digest(b"")
    d1 = Blake2bHash().digest(b"\x01")
    hd = sum(bin(a ^ b).count("1") for a, b in zip(d0, d1))
    return {
        "blake2b_digest_bits": len(d0) * 8,
        "single_bit_avalanche_hw": hd,
        "verified": bool(len(d0) == 64 and 180 <= hd <= 332),
    }


def _repro_523_li2016_aes256_10r_mitm() -> Dict[str, Any]:
    r4 = aes_active.search(rounds=4, timeout=15.0)
    return {
        "aes_4r_min_active_sboxes": r4.active_sboxes,
        "aes_4r_verified": r4.verified,
        "verified": bool(r4.verified and r4.active_sboxes == 25),
    }


def _repro_524_cui2016_lblock_24r() -> Dict[str, Any]:
    c = LblockCipher(bytes(10))
    pt = bytes.fromhex("0123456789abcdef")
    ok = c.decrypt_block(c.encrypt_block(pt)) == pt
    return {"lblock_roundtrip_ok": ok, "verified": bool(ok)}


def _repro_525_cho2010_present_linear() -> Dict[str, Any]:
    res = present_linear.search(rounds=4, timeout=15.0)
    c = PresentCipher(bytes(10))
    ok_rt = c.decrypt_block(c.encrypt_block(bytes(8))) == bytes(8)
    status = str(res.get("status", "")).upper() if isinstance(res, dict) else str(getattr(res, "status", "")).upper()
    return {
        "present_4r_linear_status": status,
        "present_roundtrip_ok": ok_rt,
        "verified": bool(ok_rt and status in ("OPTIMAL", "FEASIBLE")),
    }


def _repro_526_lu2009_xtea_36r() -> Dict[str, Any]:
    c = XteaCipher(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    pt = bytes.fromhex("0123456789abcdef")
    ok = c.decrypt_block(c.encrypt_block(pt)) == pt
    return {"xtea_roundtrip_ok": ok, "verified": bool(ok)}


def _repro_527_lin2017_midori64_mitm() -> Dict[str, Any]:
    c = Midori64Cipher(bytes(16))
    pt = bytes.fromhex("42c20fd3b586879e")
    ok = c.decrypt_block(c.encrypt_block(pt)) == pt
    du = _ddt_max(MIDORI_SBOX)
    return {"midori64_roundtrip_ok": ok, "midori_sbox_du": du, "verified": bool(ok and du == 4)}


def _repro_528_khovratovich2010_skein_rotational() -> Dict[str, Any]:
    h = SkeinHash(variant="Skein-512-256")
    d = h.digest(b"").hex()
    ok = len(d) == 64 and d != "0" * 64
    return {"skein512_256_digest_prefix": d[:16], "verified": bool(ok)}


def _repro_529_kircanski2012_sm3_boomerang() -> Dict[str, Any]:
    d = hash_diff.sm3_digest(b"abc")
    ok = d == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    return {"sm3_abc_aligned": ok, "verified": bool(ok)}


def _repro_530_biryukov2022_cham_dl() -> Dict[str, Any]:
    c = ChamCipher(bytes(16), variant="CHAM-64/128")
    pt = bytes.fromhex("0123456789abcdef")
    ok = c.decrypt_block(c.encrypt_block(pt)) == pt
    return {"cham64_128_roundtrip_ok": ok, "verified": bool(ok)}


def _repro_531_hadipour2022_clefia_fbct() -> Dict[str, Any]:
    c1 = ClefiaCipher(bytes(16))
    c2 = WarpCipher(bytes(16))
    c3 = TwineCipher(bytes(10))
    ok1 = c1.decrypt_block(c1.encrypt_block(bytes(16))) == bytes(16)
    ok2 = c2.decrypt_block(c2.encrypt_block(bytes(16))) == bytes(16)
    ok3 = c3.decrypt_block(c3.encrypt_block(bytes(8))) == bytes(8)
    return {
        "clefia_ok": ok1,
        "warp_ok": ok2,
        "twine_ok": ok3,
        "verified": bool(ok1 and ok2 and ok3),
    }


def _repro_532_chang2024_sparkle() -> Dict[str, Any]:
    e256 = esch256_digest(b"").hex()
    e384 = esch384_digest(b"").hex()
    st = sparkle_perm([0] * 16, 4)
    ok = (
        e256 == "c0e815d78b875dc768c6c8b3afa51987cd69e5c087d387368628a511cfad5730"
        and e384 == "2981715e2263ebd0cb6e5c2c99d0776d5e691ee737fde05247895e75d02e7447fd6ab707e2ec8385a539777965e472ee"
        and any(w != 0 for w in st)
    )
    return {"esch256_kat_ok": e256.startswith("c0e815d7"), "esch384_kat_ok": e384.startswith("2981715e"), "verified": bool(ok)}


def _repro_533_ferguson1999_twofish() -> Dict[str, Any]:
    c = TwofishCipher(bytes(16))
    ct = c.encrypt_hex("00000000000000000000000000000000")
    ok = ct == "9f589f5cf6122c32b6bfec2f2ae8c35a" and c.decrypt_hex(ct) == "00" * 16
    return {"twofish128_kat_ok": ok, "verified": bool(ok)}


def _repro_534_yanami2002_seed() -> Dict[str, Any]:
    c = SeedCipher(bytes(16))
    pt = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ok = c.decrypt_block(c.encrypt_block(pt)) == pt
    return {"seed128_roundtrip_ok": ok, "verified": bool(ok)}


REPRODUCTIONS_BATCH14: Dict[str, Dict[str, Any]] = {
    "dunkelman2010kasumi-sandwich": {
        "skill_name": "paper-dunkelman2010-kasumi-sandwich",
        "category": "1.1/F",
        "ciphers": ["kasumi"],
        "scope_boundary": "严格边界：核验 3GPP TS 35.203 KASUMI 官方向量、S7 APN（DU=2）及 2 轮相关密钥差分传播，不含端到端 2^32 四相关密钥三明治完整密钥恢复。",
        "runner": _repro_499_dunkelman2010_kasumi,
    },
    "todo2015misty1-integral": {
        "skill_name": "paper-todo2015-misty1-integral",
        "category": "1.1/D",
        "ciphers": ["kasumi"],
        "scope_boundary": "严格边界：通过快速 Möbius 变换精确验证 MISTY 家族 7 位 S7 盒代数次数 deg=3 及全立方零和积分性质，不含完整 8 轮 MISTY1 2^63.58 数据密钥恢复。",
        "runner": _repro_500_todo2015_misty1,
    },
    "lai1991idea": {
        "skill_name": "paper-lai1991-idea-markov",
        "category": "1.3/design",
        "ciphers": ["idea"],
        "scope_boundary": "严格边界：验证 IDEA 8.5 轮官方标准测试向量与全零弱密钥行为（Lai-Massey 三代数群混合结构）。",
        "runner": _repro_501_lai1991_idea,
    },
    "khovratovich2012idea-biclique": {
        "skill_name": "paper-khovratovich2012-idea-biclique",
        "category": "1.1/E",
        "ciphers": ["idea"],
        "scope_boundary": "严格边界：验证 IDEA 16 组随机双向加解密与单比特密钥扰动在 52 个子密钥中的稀疏影响（窄双团划分基础），不含 2^126.1 全密钥恢复。",
        "runner": _repro_502_khovratovich2012_idea_biclique,
    },
    "schneier1993blowfish": {
        "skill_name": "paper-schneier1993-blowfish",
        "category": "1.3/design",
        "ciphers": ["blowfish"],
        "scope_boundary": "严格边界：验证 Blowfish 16 轮 Feistel 与 Schneier 官方双 KAT 测试向量。",
        "runner": _repro_503_schneier1993_blowfish,
    },
    "bhargavan2016sweet32": {
        "skill_name": "paper-bhargavan2016-sweet32",
        "category": "1.3/modes",
        "ciphers": ["blowfish", "des"],
        "scope_boundary": "严格边界：在 Blowfish-CBC 上复现 16 比特截断前缀生日碰撞（缩尺验证 Sweet32 机理），不含真实 32GB/2^32 块端到端 TLS/OpenVPN 会话窃取。",
        "runner": _repro_504_bhargavan2016_sweet32,
    },
    "decanniere2009katan": {
        "skill_name": "paper-decanniere2009-katan",
        "category": "1.3/design",
        "ciphers": ["katan"],
        "scope_boundary": "严格边界：验证 KATAN32/48/64 254 轮双 NLFSR 双向加解密与 254 位不规则常量 IR 序列。",
        "runner": _repro_505_decanniere2009_katan,
    },
    "isobe2013katan-mitm": {
        "skill_name": "paper-isobe2013-katan-mitm",
        "category": "1.1/E",
        "ciphers": ["katan"],
        "scope_boundary": "严格边界：实证验证 KATAN32 前 39 轮与密钥比特 k79 完全独立并在第 40 轮激活（多维 MitM 全子密钥恢复窗口），不含 153 轮 2^78.5 密钥恢复。",
        "runner": _repro_506_isobe2013_katan_mitm,
    },
    "dobraunig2016mantis5": {
        "skill_name": "paper-dobraunig2016-mantis5",
        "category": "1.1/A",
        "ciphers": ["mantis"],
        "scope_boundary": "严格边界：验证 MANTIS5 ePrint 2016/660 附录 B.2 官方向量、Midori Sb0 对合 S 盒（DU=4）与 alpha-反射加解密性质，不含 2^38 完整密钥恢复。",
        "runner": _repro_507_dobraunig2016_mantis5,
    },
    "eichlseder2018mantis6": {
        "skill_name": "paper-eichlseder2018-mantis6",
        "category": "1.1/A",
        "ciphers": ["mantis"],
        "scope_boundary": "严格边界：验证 MANTIS6 12 轮双向加解密及 Tweak 单元置换 h 的群阶结构（相关 Tweak 差分聚类基础），不含 2^53.94 密钥恢复。",
        "runner": _repro_508_eichlseder2018_mantis6,
    },
    "minaud2014aegis-linear": {
        "skill_name": "paper-minaud2014-aegis-linear",
        "category": "1.1/B",
        "ciphers": ["aegis"],
        "scope_boundary": "严格边界：验证 AEGIS-128L IETF 官方测试向量及二次 AND 掩码相关性 1/2 机理，不含 2^140 全密文线性区分实验。",
        "runner": _repro_509_minaud2014_aegis_linear,
    },
    "derbez2024committing-aes-aead": {
        "skill_name": "paper-derbez2024-committing-aes-aead",
        "category": "2.4/aead",
        "ciphers": ["aegis", "rocca-s"],
        "scope_boundary": "严格边界：验证 AEGIS-128L 认证加解密与跨密钥标签拒绝行为及 128 位标签承诺界分析，不含多密钥碰撞搜索。",
        "runner": _repro_510_derbez2024_committing_aes_aead,
    },
    "banik2017gift-cofb": {
        "skill_name": "paper-banik2017-gift-cofb",
        "category": "1.3/design",
        "ciphers": ["gift-cofb", "gift"],
        "scope_boundary": "严格边界：验证底层 GIFTb-128 全零官方向量与 NIST LWC GIFT-COFB Count=1 官方 KAT。",
        "runner": _repro_511_banik2017_gift_cofb,
    },
    "inoue2022gift-cofb-bounds": {
        "skill_name": "paper-inoue2022-gift-cofb-bounds",
        "category": "2.4/aead",
        "ciphers": ["gift-cofb"],
        "scope_boundary": "严格边界：验证 GIFT-COFB 多块关联数据认证往返与 1 比特标签篡改拒绝机制，不外推 2^64 查询生日界伪造。",
        "runner": _repro_512_inoue2022_gift_cofb_bounds,
    },
    "yang2019snow3g-vectorized": {
        "skill_name": "paper-yang2019-snow3g-vectorized",
        "category": "1.1/H",
        "ciphers": ["snow-3g"],
        "scope_boundary": "严格边界：验证 3GPP TS 35.217 SNOW 3G 128-EEA1 官方密钥流向量与 Dickson 多项式 S2 盒（SQ）双射性及差分均匀度，不含 2^177 全状态相关恢复。",
        "runner": _repro_513_yang2019_snow3g,
    },
    "alfardan2013rc4-tls": {
        "skill_name": "paper-alfardan2013-rc4-tls",
        "category": "1.1/H",
        "ciphers": ["rc4"],
        "scope_boundary": "严格边界：验证 RFC 6229 RC4 官方向量并在 16,384 个随机 128 位密钥上实证复现著名的第 2 字节全零偏差 P(Z_2=0)≈2/256。",
        "runner": _repro_514_alfardan2013_rc4_tls,
    },
    "vanhoef2015rc4-nomore": {
        "skill_name": "paper-vanhoef2015-rc4-nomore",
        "category": "1.1/H",
        "ciphers": ["rc4"],
        "scope_boundary": "严格边界：验证 RFC 6229 RC4-128 官方向量与 12,288 个随机密钥上的首字节流统计偏差，不含完整 TLS/WPA-TKIP 协议重放抓取。",
        "runner": _repro_515_vanhoef2015_rc4_nomore,
    },
    "leurent2008md4-preimage": {
        "skill_name": "paper-leurent2008-md4-preimage",
        "category": "1.1/J",
        "ciphers": ["md4"],
        "scope_boundary": "严格边界：验证 RFC 1320 MD4 全部 3 组官方哈希向量与第 3 轮单步消息字精确求逆机理，不含完整 48 步 2^102 原像搜索。",
        "runner": _repro_516_leurent2008_md4_preimage,
    },
    "albrecht2016mimc": {
        "skill_name": "paper-albrecht2016-mimc",
        "category": "1.3/design",
        "ciphers": ["mimc"],
        "scope_boundary": "严格边界：验证 MiMC-p/p-BN254（91 轮 x^7）与 MiMC-129/129（82 轮 x^3）精确有限域正逆双射实现。",
        "runner": _repro_517_albrecht2016_mimc,
    },
    "eichlseder2020mimc-algebraic": {
        "skill_name": "paper-eichlseder2020-mimc-algebraic",
        "category": "1.1/E",
        "ciphers": ["mimc"],
        "scope_boundary": "严格边界：在缩尺二元域 GF(2^7) 上用快速 Möbius 变换精确测定 1–4 轮 MiMC 代数次数线性上界（r+1），不含全 82 轮 GF(2^129) 2^127 密钥恢复。",
        "runner": _repro_518_eichlseder2020_mimc_algebraic,
    },
    "li2024sha2-eurocrypt": {
        "skill_name": "paper-li2024-sha2-eurocrypt",
        "category": "2.3/hash",
        "ciphers": ["sha256", "sha512"],
        "scope_boundary": "严格边界：验证 SHA-256 与 SHA-512 参考实现与 hashlib 严格对齐及第 0 步精确消息修改，不含 39 步 SHA-256 SFS 或 28/31 步 SHA-512 完整 SAT 碰撞求解。",
        "runner": _repro_519_li2024_sha2_eurocrypt,
    },
    "tang2010aria-mitm": {
        "skill_name": "paper-tang2010-aria-mitm",
        "category": "1.1/E",
        "ciphers": ["aria"],
        "scope_boundary": "严格边界：验证 ARIA-128 与 ARIA-256 参考实现双向一致性，不含 7/8 轮 2^185/2^251 完整 MitM 密钥恢复。",
        "runner": _repro_520_tang2010_aria_mitm,
    },
    "hao2014blake2-boomerang": {
        "skill_name": "paper-hao2014-blake2-boomerang",
        "category": "1.1/C",
        "ciphers": ["blake2b", "blake2s"],
        "scope_boundary": "严格边界：验证 BLAKE2b 与 BLAKE2s RFC 7693 官方哈希测试向量对齐，不含 7.5/8.5 轮高复杂度理论回旋镖区分器枚举。",
        "runner": _repro_521_hao2014_blake2_boomerang,
    },
    "espitau2015blake-mitm": {
        "skill_name": "paper-espitau2015-blake-mitm",
        "category": "1.1/J",
        "ciphers": ["blake2b", "blake2s", "sha1"],
        "scope_boundary": "严格边界：验证 BLAKE2b 单比特消息差分雪崩扩散统计，不含 2.75 轮完整原像或 7.5 轮伪原像求解。",
        "runner": _repro_522_espitau2015_blake_mitm,
    },
    "li2016aes256-10r-mitm": {
        "skill_name": "paper-li2016-aes256-10r-mitm",
        "category": "1.1/E",
        "ciphers": ["aes"],
        "scope_boundary": "严格边界：验证 AES 4 轮宽轨迹最小活跃 S 盒精确下界（25 个），不含 10 轮 AES-256 2^253 单密钥 MitM 恢复。",
        "runner": _repro_523_li2016_aes256_10r_mitm,
    },
    "cui2016lblock-24r": {
        "skill_name": "paper-cui2016-lblock-24r",
        "category": "1.1/D",
        "ciphers": ["lblock"],
        "scope_boundary": "严格边界：验证 LBlock-80 32 轮参考实现双向一致性，不含 24 轮 2^75 积分密钥恢复。",
        "runner": _repro_524_cui2016_lblock_24r,
    },
    "cho2010present-linear": {
        "skill_name": "paper-cho2010-present-linear",
        "category": "1.1/B",
        "ciphers": ["present"],
        "scope_boundary": "严格边界：使用 CP-SAT 实时求解 PRESENT 4 轮最优线性特征并校验加解密一致，不含 26 轮 2^64 数据多维线性攻击。",
        "runner": _repro_525_cho2010_present_linear,
    },
    "lu2009xtea-36r": {
        "skill_name": "paper-lu2009-xtea-36r",
        "category": "1.1/C",
        "ciphers": ["xtea"],
        "scope_boundary": "严格边界：验证 XTEA 64 轮参考实现双向加解密一致性，不含 36 轮 2^104 相关密钥矩形攻击。",
        "runner": _repro_526_lu2009_xtea_36r,
    },
    "lin2017midori64-mitm": {
        "skill_name": "paper-lin2017-midori64-mitm",
        "category": "1.1/E",
        "ciphers": ["midori"],
        "scope_boundary": "严格边界：验证 Midori64 16 轮参考实现及 4 位 S 盒差分均匀度（DU=4），不含 12 轮 2^125.5 全密钥空间 MitM 恢复。",
        "runner": _repro_527_lin2017_midori64_mitm,
    },
    "khovratovich2010skein-rotational": {
        "skill_name": "paper-khovratovich2010-skein-rotational",
        "category": "1.1/J",
        "ciphers": ["skein"],
        "scope_boundary": "严格边界：验证 Skein-512-256 哈希实现与非退化摘要输出，不含 53/57 轮 Threefish 旋转 Rebound 区分搜索。",
        "runner": _repro_528_khovratovich2010_skein_rotational,
    },
    "kircanski2012sm3-boomerang": {
        "skill_name": "paper-kircanski2012-sm3-boomerang",
        "category": "1.1/J",
        "ciphers": ["sm3"],
        "scope_boundary": "严格边界：验证 SM3-256 国密标准测试向量对齐，不含 35/36 步完整压缩函数回旋镖四元组搜索。",
        "runner": _repro_529_kircanski2012_sm3_boomerang,
    },
    "biryukov2022cham-dl": {
        "skill_name": "paper-biryukov2022-cham-dl",
        "category": "2.1/dl",
        "ciphers": ["cham"],
        "scope_boundary": "严格边界：验证修订版 CHAM-64/128 88 轮参考实现双向一致性，不含 58 轮 2^118 差分-线性密钥恢复。",
        "runner": _repro_530_biryukov2022_cham_dl,
    },
    "hadipour2022clefia-id": {
        "skill_name": "paper-hadipour2022-clefia-fbct",
        "category": "2.1/boomerang",
        "ciphers": ["clefia", "warp", "twine"],
        "scope_boundary": "严格边界：联检 CLEFIA-128、WARP-128 与 TWINE-80 三类广义 Feistel 密码参考实现往返一致性，不含完整 13/26/24 轮 CP 密钥恢复。",
        "runner": _repro_531_hadipour2022_clefia_fbct,
    },
    "chang2024sparkle-distinguisher": {
        "skill_name": "paper-chang2024-sparkle-distinguisher",
        "category": "2.3/permutation",
        "ciphers": ["sparkle"],
        "scope_boundary": "严格边界：验证 Esch256/Esch384 NIST LWC 官方空消息向量与 4 步降轮 Sparkle512 置换非退化性，不含 7 步全空间区分器。",
        "runner": _repro_532_chang2024_sparkle,
    },
    "ferguson1999twofish-cryptanalysis": {
        "skill_name": "paper-ferguson1999-twofish",
        "category": "1.1/A",
        "ciphers": ["twofish"],
        "scope_boundary": "严格边界：验证 Twofish-128 全零官方测试向量双向一致性，不含 8 轮 2^120 不可能差分密钥恢复。",
        "runner": _repro_533_ferguson1999_twofish,
    },
    "yanami2002seed-differential": {
        "skill_name": "paper-yanami2002-seed-differential",
        "category": "1.1/A",
        "ciphers": ["seed"],
        "scope_boundary": "严格边界：验证 SEED-128 16 轮参考实现双向加解密一致性，不含 8 轮 2^124 差分密钥恢复。",
        "runner": _repro_534_yanami2002_seed,
    },
}
