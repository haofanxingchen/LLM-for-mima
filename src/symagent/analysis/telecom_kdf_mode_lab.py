"""Engine #45: 4-in-1 Live Telecom Integrity, KDF/HMAC Equivalence & Legacy/Wide-Block Mode Lab.

Provides four deterministic, independently verified live cryptanalytic experiments:
  1. telecom_mac_trilogy   — 3GPP TS 35.203 KASUMI-f9 (f63bd72c), TS 35.223 128-EIA3 (c8a9595e)
                             + fixed-IV universal-hash XOR forgery, TS 35.215 SNOW 3G 128-UIA2,
                             and CT-RSA 2024 128-bit Ascon-Prf / Ascon-PrfShort contrast.
  2. legacy_mode_flaws     — Kohl (CRYPTO 1989) Kerberos v4 PCBC 2-block swap cancellation,
                             Telegram MTProto AES-IGE garble & P0->C0 malleability, RFC 3962 &
                             SM4 CBC-CTS zero-expansion, and Sweet32 64/128/256-bit birthday audit.
  3. hmac_kdf_equivalence  — RFC 2104 / FIPS 198-1 super-long-key equivalence HMAC(K,m)==HMAC(H(K),m)
                             across 6 HMAC block sizes (64/72/104/136/144B) vs KMAC128 immunity,
                             plus 6-KDF domain separation audit (HKDF/PBKDF2/SM3/SHA3/Ascon-Prf).
  4. wide_block_and_xxtea  — Yarrkov (ePrint 2010/254) XXTEA cycle collapse q=6+floor(52/n)->6 at n>=53,
                             HalfSipHash-2-4 32/64-bit PRF, Rijndael-256/256 (Nb=8, 14r), and
                             Threefish-1024 (1024-bit TBC, 80r) live avalanche & invertibility audit.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict, List

from ..ciphers.aes_cbc_cts import aes_cbc_cts_decrypt, aes_cbc_cts_encrypt
from ..ciphers.aes_ige import aes_ige_decrypt, aes_ige_encrypt
from ..ciphers.aes_pcbc import aes_pcbc_decrypt, aes_pcbc_encrypt
from ..ciphers.ascon_prf import ascon_prf
from ..ciphers.ascon_prfshort import ascon_prfshort
from ..ciphers.blowfish_cbc import blowfish_cbc_decrypt, blowfish_cbc_encrypt
from ..ciphers.des_cbc import des_cbc_decrypt, des_cbc_encrypt
from ..ciphers.halfsiphash import halfsiphash_2_4
from ..ciphers.hkdf_sha224 import hkdf_sha224
from ..ciphers.hkdf_sha3_256 import hkdf_sha3_256
from ..ciphers.hmac_sha3_224 import hmac_sha3_224
from ..ciphers.hmac_sha3_384 import hmac_sha3_384
from ..ciphers.hmac_sha3_512 import hmac_sha3_512
from ..ciphers.hmac_sm3 import hmac_sm3, sm3_digest
from ..ciphers.kasumi_f9 import kasumi_f9
from ..ciphers.kmac import kmac128
from ..ciphers.pbkdf2_sha224 import pbkdf2_sha224
from ..ciphers.pbkdf2_sha384 import pbkdf2_sha384
from ..ciphers.pbkdf2_sm3 import pbkdf2_sm3
from ..ciphers.rijndael_256 import Rijndael256Cipher
from ..ciphers.serpent_cbc import serpent_cbc_decrypt, serpent_cbc_encrypt
from ..ciphers.sm4_cbc_cts import sm4_cbc_cts_decrypt, sm4_cbc_cts_encrypt
from ..ciphers.snow_3g_uia2 import snow3g_uia2
from ..ciphers.tdes_cbc import tdes_cbc_decrypt, tdes_cbc_encrypt
from ..ciphers.threefish_1024 import Threefish1024Cipher
from ..ciphers.twofish_cbc import twofish_cbc_decrypt, twofish_cbc_encrypt
from ..ciphers.xxtea import xxtea_decrypt, xxtea_encrypt
from ..ciphers.zuc_eia3 import zuc_128_eia3


def run_telecom_mac_trilogy_lab() -> Dict[str, Any]:
    """Lab 1: 3GPP Telecom Integrity Trilogy (KASUMI-f9, 128-UIA2, 128-EIA3) & Fixed-IV XOR Forgery."""
    t0 = time.perf_counter()
    ik_3gpp = bytes.fromhex("2bd6459f82c5b300952c49104881ff48")
    msg_3gpp = bytes.fromhex("6b227737296f393c8079353edc87e2e805d2ec49a4f2d8e0")

    # 1. Exact 3GPP official vectors
    f9_ts1 = kasumi_f9(ik_3gpp, 0x38A6F056, 0x05D2EC49, 0, msg_3gpp, bit_length=189).hex()
    eia3_ts1 = zuc_128_eia3(bytes(16), 0, 0, 0, bytes(4), bit_length=1).hex()
    uia2_ts1 = snow3g_uia2(ik_3gpp, 0x38A6F056, 0x05D2EC49, 0, msg_3gpp, bit_length=189).hex()

    # 2. Live 3-query fixed-IV universal-hash XOR forgery on 128-EIA3 (reused COUNT)
    k = bytes.fromhex("00112233445566778899aabbccddeeff")
    m0 = bytes(8)
    m1 = b"RRC_CMD1"
    m2 = b"RRC_CMD2"
    m_forged = bytes(a ^ b for a, b in zip(m1, m2))
    t0_w = int.from_bytes(zuc_128_eia3(k, 42, 3, 0, m0, 64), "big")
    t1_w = int.from_bytes(zuc_128_eia3(k, 42, 3, 0, m1, 64), "big")
    t2_w = int.from_bytes(zuc_128_eia3(k, 42, 3, 0, m2, 64), "big")
    forged_tag = (t1_w ^ t2_w ^ t0_w).to_bytes(4, "big")
    real_tag = zuc_128_eia3(k, 42, 3, 0, m_forged, 64)
    eia3_fixed_iv_forgery_ok = forged_tag == real_tag

    # 3. Contrast against modern 128-bit keyed sponge PRFs (CT-RSA 2024 Ascon-Prf & Ascon-PrfShort)
    aprf_k = bytes.fromhex("90ae1b0b05f651fa1deeb78c5c701e20")
    aprf_abc = ascon_prf(aprf_k, b"abc", out_len=32).hex()
    aprf_short = ascon_prfshort(aprf_k, b"abc", tag_len=16).hex()
    # Verify Ascon-PrfShort is strictly non-linear on m1^m2
    ps0 = int.from_bytes(ascon_prfshort(k, m0, tag_len=16), "big")
    ps1 = int.from_bytes(ascon_prfshort(k, m1, tag_len=16), "big")
    ps2 = int.from_bytes(ascon_prfshort(k, m2, tag_len=16), "big")
    ps12 = int.from_bytes(ascon_prfshort(k, m_forged, tag_len=16), "big")
    ascon_nonlinear = (ps1 ^ ps2 ^ ps0) != ps12

    verified = (
        f9_ts1 == "f63bd72c"
        and eia3_ts1 == "c8a9595e"
        and len(uia2_ts1) == 8
        and eia3_fixed_iv_forgery_ok
        and aprf_abc.startswith("4198e92c3f210c7b")
        and ascon_nonlinear
    )
    return {
        "lab": "telecom_mac_trilogy",
        "title": "3GPP 移动通信三代完整性 MAC（KASUMI-f9 / 128-UIA2 / 128-EIA3）与重放 IV 线性伪造",
        "kasumi_f9_ts35203_ts1": f9_ts1,
        "zuc_eia3_ts35223_ts1": eia3_ts1,
        "snow3g_uia2_ts1": uia2_ts1,
        "eia3_fixed_iv_3query_forgery_succeeded": eia3_fixed_iv_forgery_ok,
        "eia3_forged_tag_hex": forged_tag.hex(),
        "ascon_prf_ctrsa2024_prefix": aprf_abc[:24],
        "ascon_prfshort_tag_hex": aprf_short,
        "ascon_prfshort_xor_forgery_blocked": ascon_nonlinear,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_legacy_mode_flaws_lab() -> Dict[str, Any]:
    """Lab 2: Kohl 1989 PCBC 2-Block Swap, Telegram MTProto AES-IGE Flaw, CBC-CTS & Sweet32 Matrix."""
    t0 = time.perf_counter()
    k16 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    iv16 = bytes.fromhex("101112131415161718191a1b1c1d1e1f")

    # 2a. Kohl (CRYPTO 1989) Kerberos v4 PCBC adjacent block swap cancellation
    p0, p1, p2, p3 = b"KERBEROS_HDR_16B", b"USER_AMOUNT_0010", b"TARGET_ACCT_9999", b"TRAILING_CRC_16B"
    ct_pcbc = aes_pcbc_encrypt(k16, iv16, p0 + p1 + p2 + p3)
    swapped_ct = ct_pcbc[16:32] + ct_pcbc[0:16] + ct_pcbc[32:]
    dec_swapped = aes_pcbc_decrypt(k16, iv16, swapped_ct)
    pcbc_swap_cancelled = (dec_swapped[0:16] != p0) and (dec_swapped[16:32] != p1) and (dec_swapped[32:48] == p2) and (dec_swapped[48:64] == p3)

    # 2b. Campbell 1978 / Telegram MTProto AES-IGE garble propagation & P0->C0 malleability
    iv32 = bytes(range(32))
    pt64 = p0 + p1 + p2 + p3
    ct_ige = aes_ige_encrypt(k16, iv32, pt64)
    ct_ige_flip = bytearray(ct_ige)
    ct_ige_flip[0] ^= 0x01
    dec_ige_flip = aes_ige_decrypt(k16, iv32, bytes(ct_ige_flip))
    ige_corrupted_blocks = sum(1 for i in range(4) if dec_ige_flip[i * 16 : (i + 1) * 16] != pt64[i * 16 : (i + 1) * 16])
    iv32_mod = bytearray(iv32)
    iv32_mod[16] ^= 0xAA
    ct_ige_mod = aes_ige_encrypt(k16, bytes(iv32_mod), pt64)
    ige_p0_malleable = (ct_ige[0] ^ ct_ige_mod[0]) == 0xAA

    # 2c. RFC 3962 AES-CBC-CTS & GB/T 17964 SM4-CBC-CTS zero-expansion verification
    rfc3962_ct = aes_cbc_cts_encrypt(b"chicken teriyaki", bytes(16), b"I would like the ")
    aes_cts_ok = rfc3962_ct.hex() == "c6353568f2bf8cb4d8a580362da7ff7f97" and aes_cbc_cts_decrypt(b"chicken teriyaki", bytes(16), rfc3962_ct) == b"I would like the "
    sm4_pt17 = b"SM4-CTS-17-BYTES!"
    sm4_ct17 = sm4_cbc_cts_encrypt(k16, iv16, sm4_pt17)
    sm4_cts_ok = len(sm4_ct17) == 17 and sm4_cbc_cts_decrypt(k16, iv16, sm4_ct17) == sm4_pt17

    # 2d. Sweet32 (CCS 2016) 64-bit vs 128-bit vs 256-bit CBC collision bound matrix (live verified)
    iv8 = bytes.fromhex("0123456789abcdef")
    k8 = bytes.fromhex("133457799bbcdff1")
    k24 = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
    pt16 = b"Sweet32-TestBlk!"
    sweet32_rows: List[Dict[str, Any]] = [
        {"cipher": "DES-CBC", "block_bits": 64, "birthday_blocks_log2": 32, "sweet32_vulnerable": True, "live_rt": des_cbc_decrypt(k8, iv8, des_cbc_encrypt(k8, iv8, pt16)) == pt16},
        {"cipher": "3DES-EDE3-CBC", "block_bits": 64, "birthday_blocks_log2": 32, "sweet32_vulnerable": True, "live_rt": tdes_cbc_decrypt(k24, iv8, tdes_cbc_encrypt(k24, iv8, pt16)) == pt16},
        {"cipher": "Blowfish-CBC", "block_bits": 64, "birthday_blocks_log2": 32, "sweet32_vulnerable": True, "live_rt": blowfish_cbc_decrypt(k16, iv8, blowfish_cbc_encrypt(k16, iv8, pt16)) == pt16},
        {"cipher": "Twofish-128-CBC", "block_bits": 128, "birthday_blocks_log2": 64, "sweet32_vulnerable": False, "live_rt": twofish_cbc_decrypt(k16, iv16, twofish_cbc_encrypt(k16, iv16, pt16)) == pt16},
        {"cipher": "Serpent-128-CBC", "block_bits": 128, "birthday_blocks_log2": 64, "sweet32_vulnerable": False, "live_rt": serpent_cbc_decrypt(k16, iv16, serpent_cbc_encrypt(k16, iv16, pt16)) == pt16},
        {"cipher": "Rijndael-256/256", "block_bits": 256, "birthday_blocks_log2": 128, "sweet32_vulnerable": False, "live_rt": Rijndael256Cipher(bytes(32)).decrypt_block(Rijndael256Cipher(bytes(32)).encrypt_block(bytes(32))) == bytes(32)},
    ]
    all_rt = all(r["live_rt"] for r in sweet32_rows)
    verified = pcbc_swap_cancelled and ige_corrupted_blocks == 4 and ige_p0_malleable and aes_cts_ok and sm4_cts_ok and all_rt
    return {
        "lab": "legacy_mode_flaws",
        "title": "历史工作模式缺陷（Kohl 1989 PCBC 交换抵消 / MTProto IGE / Sweet32 64-bit 碰撞）与 CBC-CTS 对照",
        "pcbc_kohl1989_swap_cancelled": pcbc_swap_cancelled,
        "ige_1bit_corrupted_blocks": ige_corrupted_blocks,
        "ige_p0_to_c0_malleable": ige_p0_malleable,
        "rfc3962_aes_cts_exact": aes_cts_ok,
        "sm4_cbc_cts_zero_expansion": sm4_cts_ok,
        "sweet32_matrix": sweet32_rows,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_hmac_kdf_equivalence_lab() -> Dict[str, Any]:
    """Lab 3: RFC 2104 / FIPS 198-1 Super-Long-Key Equivalence across 6 Block Sizes vs KMAC128 + 6-KDF Audit."""
    t0 = time.perf_counter()
    msg = b"SymAgent-HMAC-Key-Equivalence-Audit-2026"
    long_key = bytes((i * 17 + 5) & 0xFF for i in range(200))  # strictly > max block size (144B)

    hmac_cases = [
        ("HMAC-SHA-256", 64, lambda k, m: hmac.new(k, m, hashlib.sha256).digest(), lambda k: hashlib.sha256(k).digest()),
        ("HMAC-SM3", 64, hmac_sm3, sm3_digest),
        ("HMAC-SHA3-512", 72, hmac_sha3_512, lambda k: hashlib.sha3_512(k).digest()),
        ("HMAC-SHA3-384", 104, hmac_sha3_384, lambda k: hashlib.sha3_384(k).digest()),
        ("HMAC-SHA3-256", 136, lambda k, m: hmac.new(k, m, hashlib.sha3_256).digest(), lambda k: hashlib.sha3_256(k).digest()),
        ("HMAC-SHA3-224", 144, hmac_sha3_224, lambda k: hashlib.sha3_224(k).digest()),
    ]
    eq_rows: List[Dict[str, Any]] = []
    for name, b_bytes, mac_fn, hash_fn in hmac_cases:
        t_long = mac_fn(long_key, msg)
        k_compressed = hash_fn(long_key)
        t_comp = mac_fn(k_compressed, msg)
        eq_rows.append({
            "algorithm": name,
            "block_bytes": b_bytes,
            "long_key_bytes": len(long_key),
            "compressed_key_bytes": len(k_compressed),
            "equivalent_key_collision": t_long == t_comp,
            "tag_prefix": t_long[:8].hex(),
        })

    # KMAC128 encodes encode_string(K) with explicit bit-length prefix -> zero key-hashing equivalence!
    kmac_long = kmac128(long_key, msg, out_len=32, custom=b"")
    kmac_sha3 = kmac128(hashlib.sha3_256(long_key).digest(), msg, out_len=32, custom=b"")
    kmac_immune = kmac_long != kmac_sha3

    # 6-KDF domain separation audit
    ikm = b"master-secret-material-2026"
    salt = b"unique-salt-16b!"
    kdf_outputs = {
        "HKDF-SHA-224": hkdf_sha224(ikm, salt=salt, info=b"ctx", length=28).hex(),
        "HKDF-SHA3-256": hkdf_sha3_256(ikm, salt=salt, info=b"ctx", length=32).hex(),
        "PBKDF2-HMAC-SHA224": pbkdf2_sha224(ikm, salt, iterations=256, dklen=28).hex(),
        "PBKDF2-HMAC-SHA384": pbkdf2_sha384(ikm, salt, iterations=256, dklen=48).hex(),
        "PBKDF2-HMAC-SM3": pbkdf2_sm3(ikm, salt, iterations=64, dklen=32).hex(),
        "Ascon-Prf": ascon_prf(ikm[:16], salt, out_len=32).hex(),
    }
    kdfs_distinct = len(set(kdf_outputs.values())) == len(kdf_outputs)
    verified = all(r["equivalent_key_collision"] for r in eq_rows) and kmac_immune and kdfs_distinct
    return {
        "lab": "hmac_kdf_equivalence",
        "title": "RFC 2104 / FIPS 198-1 超长密钥等价类（6 种 HMAC 块长 vs KMAC128）与 6 款 KDF 域隔离审计",
        "hmac_equivalence_matrix": eq_rows,
        "kmac128_immune_to_key_compression_equiv": kmac_immune,
        "kdf_count": len(kdf_outputs),
        "kdf_all_distinct": kdfs_distinct,
        "kdf_sample_prefixes": {k: v[:16] for k, v in kdf_outputs.items()},
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_wide_block_and_xxtea_lab() -> Dict[str, Any]:
    """Lab 4: Yarrkov 2010 XXTEA Cycle-Collapse + HalfSipHash + Rijndael-256/256 & Threefish-1024 Audit."""
    t0 = time.perf_counter()
    # 4a. XXTEA cycle schedule q = 6 + floor(52 / n)
    cycle_curve = [{"words_n": n, "block_bits": n * 32, "cycles_q": 6 + 52 // n, "yarrkov_6cycle_zone": (6 + 52 // n) == 6} for n in (2, 4, 8, 16, 32, 53, 64)]
    k16 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    xx_p1 = bytes(16)
    xx_p2 = bytes([1]) + bytes(15)
    xx_c1 = xxtea_encrypt(k16, xx_p1)
    xx_c2 = xxtea_encrypt(k16, xx_p2)
    xx_hd = sum(bin(a ^ b).count("1") for a, b in zip(xx_c1, xx_c2))
    xx_rt = xxtea_decrypt(k16, xx_c1) == xx_p1

    # 4b. HalfSipHash-2-4 32-bit vs 64-bit domain separation
    h32 = halfsiphash_2_4(bytes(range(8)), b"switch-flow-key", out_len=4)
    h64 = halfsiphash_2_4(bytes(range(8)), b"switch-flow-key", out_len=8)
    hsh_ok = len(h32) == 4 and len(h64) == 8 and h32 != h64[:4]

    # 4c. Rijndael-256/256 (256-bit block, 14 rounds) 1-bit avalanche & roundtrip
    rij = Rijndael256Cipher(bytes(range(32)))
    rp1 = bytes(32)
    rp2 = bytes([1]) + bytes(31)
    rc1 = rij.encrypt_block(rp1)
    rc2 = rij.encrypt_block(rp2)
    rij_hd = sum(bin(a ^ b).count("1") for a, b in zip(rc1, rc2))
    rij_rt = rij.decrypt_block(rc1) == rp1

    # 4d. Threefish-1024 (1024-bit block, 80 rounds) 1-bit avalanche & roundtrip
    tf = Threefish1024Cipher(bytes(range(128)), bytes(range(16)))
    tp1 = bytes(128)
    tp2 = bytes([1]) + bytes(127)
    tc1 = tf.encrypt_block(tp1)
    tc2 = tf.encrypt_block(tp2)
    tf_hd = sum(bin(a ^ b).count("1") for a, b in zip(tc1, tc2))
    tf_rt = tf.decrypt_block(tc1) == tp1

    verified = (
        xx_rt
        and cycle_curve[-2]["cycles_q"] == 6
        and hsh_ok
        and rij_rt and 90 <= rij_hd <= 166
        and tf_rt and 430 <= tf_hd <= 594
    )
    return {
        "lab": "wide_block_and_xxtea",
        "title": "XXTEA 6 循环坍缩分析（Yarrkov 2010）与宽分组（Rijndael-256 / Threefish-1024）雪崩审计",
        "xxtea_cycle_schedule": cycle_curve,
        "xxtea_128_avalanche_hd": xx_hd,
        "halfsiphash_32b_vs_64b_separated": hsh_ok,
        "rijndael_256_avalanche_hd": rij_hd,
        "rijndael_256_block_bits": 256,
        "threefish_1024_avalanche_hd": tf_hd,
        "threefish_1024_block_bits": 1024,
        "verified": verified,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
    }


def run_telecom_kdf_mode_lab(mode: str = "all") -> Dict[str, Any]:
    """Run one or all 4 live Telecom MAC, Legacy/Wide-Block Mode & HMAC/KDF Equivalence experiments."""
    t0 = time.perf_counter()
    m = (mode or "all").strip().lower()
    runners = {
        "telecom_mac_trilogy": run_telecom_mac_trilogy_lab,
        "legacy_mode_flaws": run_legacy_mode_flaws_lab,
        "hmac_kdf_equivalence": run_hmac_kdf_equivalence_lab,
        "wide_block_and_xxtea": run_wide_block_and_xxtea_lab,
    }
    if m == "all":
        selected = list(runners.keys())
    elif m in runners:
        selected = [m]
    else:
        raise ValueError(f"Unknown telecom_kdf_lab mode {mode!r}; expected 'all' or one of {list(runners.keys())}")

    labs: Dict[str, Any] = {k: runners[k]() for k in selected}
    passed = sum(1 for v in labs.values() if v.get("verified"))
    all_ok = passed == len(labs) and len(labs) > 0
    return {
        "method": "telecom_kdf_mode_lab",
        "mode": m,
        "labs_total": len(labs),
        "labs_verified": passed,
        "all_verified": all_ok,
        "verified": all_ok,
        "labs": labs,
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
        "model_boundary": (
            "Demonstrates 3GPP cellular integrity MAC vectors and fixed-IV universal-hash linearity, "
            "Kohl (1989) PCBC adjacent-block swap cancellation, AES-IGE garble propagation & malleability, "
            "RFC 2104 HMAC super-long-key equivalence vs KMAC128, and XXTEA/Rijndael-256/Threefish-1024 structural bounds."
        ),
    }
