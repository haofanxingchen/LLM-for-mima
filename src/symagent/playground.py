"""Interactive 380-Cipher Live Encryption/Hash Playground & Bit-Flip Avalanche Debugger (Wave-48).

Provides instant, zero-setup live execution across ALL 380 implemented symmetric primitives
(block ciphers, tweakable block ciphers, AEADs, stream ciphers, hashes/XOFs, MACs, KDFs,
permutations, PRFs, and ZK/AO primitives):
  - Auto-seeds official verified KAT vectors from SQLite for 1-click zero-friction testing;
  - Executes bit-exact forward encryption/hashing + invertible decryption round-trip check;
  - Flips any single bit in Plaintext, Key, or Nonce/IV/Tweak and measures exact XOR hex diff,
    Hamming distance, changed byte indices, Strict Avalanche Criterion (SAC 50%) deviation,
    and optional multi-bit SAC sweep statistics.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from .ciphers import create_cipher, supported as supported_ciphers
from .db import query


def _clean_hex(raw: Optional[str]) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = "".join(ch for ch in s if ch in "0123456789abcdef")
    if len(s) % 2 == 1:
        s = "0" + s
    return s


def _flip_bit_in_hex(hex_str: str, bit_index: int) -> Tuple[str, int, int]:
    """Flip one bit in a hex string; if empty, flips bit 0 of a 1-byte zero message."""
    clean = _clean_hex(hex_str)
    buf = bytearray.fromhex(clean) if clean else bytearray(b"\x00")
    total_bits = len(buf) * 8
    eff_bit = int(bit_index) % total_bits
    byte_idx = eff_bit // 8
    bit_in_byte = eff_bit % 8
    buf[byte_idx] ^= 1 << bit_in_byte
    return buf.hex(), eff_bit, total_bits


def _compute_avalanche_metrics(out_hex_a: str, out_hex_b: str) -> Dict[str, Any]:
    a = bytes.fromhex(_clean_hex(out_hex_a))
    b = bytes.fromhex(_clean_hex(out_hex_b))
    max_len = max(len(a), len(b))
    if max_len == 0:
        return {
            "xor_diff_hex": "",
            "hamming_distance_bits": 0,
            "total_output_bits": 0,
            "avalanche_pct": 0.0,
            "sac_deviation_pct": 50.0,
            "changed_byte_indices": [],
            "changed_bytes_count": 0,
            "total_bytes": 0,
            "avalanche_verdict": "empty_output",
        }
    pa = a + bytes(max_len - len(a))
    pb = b + bytes(max_len - len(b))
    diff = bytes(x ^ y for x, y in zip(pa, pb))
    hd = sum(byte.bit_count() for byte in diff)
    total_bits = max_len * 8
    pct = round(100.0 * hd / float(total_bits), 2)
    dev = round(abs(pct - 50.0), 2)
    changed_indices = [i for i, v in enumerate(diff) if v != 0]
    if 35.0 <= pct <= 65.0:
        verdict = "ideal_sac"
    elif pct < 35.0:
        verdict = "weak_diffusion"
    else:
        verdict = "over_flipped"
    return {
        "xor_diff_hex": diff.hex(),
        "hamming_distance_bits": hd,
        "total_output_bits": total_bits,
        "avalanche_pct": pct,
        "sac_deviation_pct": dev,
        "changed_byte_indices": changed_indices,
        "changed_bytes_count": len(changed_indices),
        "total_bytes": max_len,
        "avalanche_verdict": verdict,
    }


def list_playground_ciphers(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Return all implemented ciphers with metadata, lifecycle status, and KAT counts for UI selection."""
    from . import lifecycle as _lc

    impl = set(supported_ciphers())
    rows = query(
        conn,
        """
        SELECT c.slug, c.name, c.family, c.block_bits, c.key_bits, c.rounds,
               c.year, c.lifecycle_status, c.lifecycle_note,
               COUNT(tv.id) AS kat_count
        FROM ciphers c
        LEFT JOIN test_vectors tv ON tv.cipher_slug = c.slug
        GROUP BY c.slug
        ORDER BY c.slug
        """,
    )
    out: List[Dict[str, Any]] = []
    for r in rows:
        slug = str(r["slug"])
        if slug not in impl:
            continue
        lc = _lc.enrich_cipher_row(dict(r))
        out.append({
            "slug": slug,
            "name": str(r["name"] or slug),
            "family": str(r["family"] or ""),
            "block_bits": r["block_bits"],
            "key_bits": r["key_bits"],
            "rounds": r["rounds"],
            "kat_count": int(r["kat_count"] or 0),
            "lifecycle_status": lc["lifecycle_status"],
            "lifecycle_badge": lc["lifecycle_badge"],
        })
    return out


def get_cipher_playground_defaults(conn: sqlite3.Connection, slug: str) -> Dict[str, Any]:
    """Load official/reference KAT defaults for any of the 380 implemented ciphers (with alias support)."""
    sl = str(slug or "").strip().lower()
    impl = set(supported_ciphers())
    if sl not in impl:
        from . import kb_dispatch as _kbd

        resolved = _kbd.resolve_cipher_slug(conn, slug)
        if resolved.get("ok") and float(resolved.get("confidence") or 0) >= 0.85 and resolved["slug"] in impl:
            sl = str(resolved["slug"])
    if sl not in impl:
        return {"ok": False, "error": f"cipher '{slug}' is not implemented in SymAgent"}

    crows = query(conn, "SELECT * FROM ciphers WHERE slug=?", (sl,))
    cinfo = dict(crows[0]) if crows else {"slug": sl, "name": sl, "family": "", "block_bits": None, "key_bits": None, "rounds": None}
    tv_rows = query(
        conn,
        "SELECT * FROM test_vectors WHERE cipher_slug=? ORDER BY verified DESC, id ASC",
        (sl,),
    )
    presets: List[Dict[str, Any]] = []
    for r in tv_rows:
        presets.append({
            "id": int(r["id"]),
            "variant": r["variant"] or "",
            "key_hex": r["key_hex"] or "",
            "iv_hex": r["iv_hex"] or "",
            "plaintext_hex": r["plaintext_hex"] or "",
            "ciphertext_hex": r["ciphertext_hex"] or "",
            "counter": int(r["counter"] or 0),
            "source": r["source"] or "",
            "verified": bool(r["verified"]),
        })

    first = presets[0] if presets else {
        "variant": "",
        "key_hex": "00" * max(1, (int(cinfo.get("key_bits") or 128) // 8)),
        "iv_hex": "",
        "plaintext_hex": "00" * max(1, (int(cinfo.get("block_bits") or 64) // 8)),
        "ciphertext_hex": "",
        "counter": 0,
        "source": "synthetic zero vector",
        "verified": False,
    }
    mode = "cipher"
    try:
        inst = create_cipher(
            sl,
            first["key_hex"] or "",
            first["variant"] or None,
            nonce_hex=first["iv_hex"] or None,
            counter=int(first["counter"] or 0),
        )
        mode = "hash" if hasattr(inst, "digest_hex") else "cipher"
    except Exception:
        mode = "hash" if str(cinfo.get("family") or "").lower() in ("hash", "mac", "kdf") else "cipher"

    return {
        "ok": True,
        "cipher": sl,
        "name": cinfo.get("name") or sl,
        "family": cinfo.get("family") or "",
        "structure": cinfo.get("structure") or "",
        "block_bits": cinfo.get("block_bits"),
        "key_bits": cinfo.get("key_bits"),
        "rounds": cinfo.get("rounds"),
        "mode": mode,
        "defaults": first,
        "presets": presets,
    }


def _eval_once(
    slug: str,
    *,
    key_hex: str,
    iv_hex: str,
    plaintext_hex: str,
    variant: Optional[str],
    counter: int,
) -> Tuple[str, str, Optional[str], bool]:
    inst = create_cipher(
        slug,
        key_hex or "",
        variant or None,
        nonce_hex=iv_hex or None,
        counter=counter,
    )
    if hasattr(inst, "digest_hex"):
        out_hex = str(inst.digest_hex(plaintext_hex)).lower()
        return "hash", out_hex, None, True
    out_hex = str(inst.encrypt_hex(plaintext_hex)).lower()
    dec_hex = str(inst.decrypt_hex(out_hex)).lower()
    return "cipher", out_hex, dec_hex, dec_hex == plaintext_hex.lower()


def run_cipher_playground(
    conn: sqlite3.Connection,
    slug: str,
    *,
    key_hex: Optional[str] = None,
    iv_hex: Optional[str] = None,
    plaintext_hex: Optional[str] = None,
    variant: Optional[str] = None,
    counter: Optional[int] = None,
    flip_target: str = "plaintext",
    flip_bit: int = 0,
    sweep_bits: int = 0,
) -> Dict[str, Any]:
    """Execute live cipher/hash + round-trip check + bit-flip Strict Avalanche Criterion debugger."""
    t0 = time.perf_counter()
    info = get_cipher_playground_defaults(conn, slug)
    if not info.get("ok"):
        return info

    sl = info["cipher"]
    d = info["defaults"]
    eff_key = _clean_hex(d["key_hex"] if key_hex is None else key_hex)
    eff_iv = _clean_hex(d["iv_hex"] if iv_hex is None else iv_hex)
    eff_pt = _clean_hex(d["plaintext_hex"] if plaintext_hex is None else plaintext_hex)
    eff_var = (d["variant"] if variant is None else str(variant)).strip() or None
    eff_cnt = int(d["counter"] if counter is None else counter)

    try:
        mode, out_hex, dec_hex, rt_ok = _eval_once(
            sl,
            key_hex=eff_key,
            iv_hex=eff_iv,
            plaintext_hex=eff_pt,
            variant=eff_var,
            counter=eff_cnt,
        )
    except Exception as exc:
        return {
            "ok": False,
            "cipher": sl,
            "error": f"execution failed: {exc}",
            "inputs": {
                "variant": eff_var or "",
                "key_hex": eff_key,
                "iv_hex": eff_iv,
                "plaintext_hex": eff_pt,
                "counter": eff_cnt,
            },
        }

    # Determine effective flip target (fallback gracefully if key/iv empty on keyless hash/perm)
    req_target = str(flip_target or "plaintext").strip().lower()
    if req_target not in ("plaintext", "key", "iv"):
        req_target = "plaintext"
    eff_target = req_target
    fallback_note = ""
    if eff_target == "key" and not eff_key:
        eff_target = "plaintext"
        fallback_note = "key_hex is empty for this primitive; switched bit-flip target to plaintext"
    elif eff_target == "iv" and not eff_iv:
        eff_target = "plaintext"
        fallback_note = "iv_hex is empty for this primitive; switched bit-flip target to plaintext"

    f_key, f_iv, f_pt = eff_key, eff_iv, eff_pt
    if eff_target == "key":
        f_key, eff_bit, target_bits = _flip_bit_in_hex(eff_key, flip_bit)
        flipped_in_hex = f_key
        orig_in_hex = eff_key
    elif eff_target == "iv":
        f_iv, eff_bit, target_bits = _flip_bit_in_hex(eff_iv, flip_bit)
        flipped_in_hex = f_iv
        orig_in_hex = eff_iv
    else:
        f_pt, eff_bit, target_bits = _flip_bit_in_hex(eff_pt, flip_bit)
        flipped_in_hex = f_pt
        orig_in_hex = eff_pt

    try:
        _, flipped_out_hex, _, _ = _eval_once(
            sl,
            key_hex=f_key,
            iv_hex=f_iv,
            plaintext_hex=f_pt,
            variant=eff_var,
            counter=eff_cnt,
        )
        av = _compute_avalanche_metrics(out_hex, flipped_out_hex)
    except Exception as exc:
        flipped_out_hex = ""
        av = {
            "error": str(exc),
            "xor_diff_hex": "",
            "hamming_distance_bits": 0,
            "total_output_bits": len(out_hex) * 4,
            "avalanche_pct": 0.0,
            "sac_deviation_pct": 50.0,
            "changed_byte_indices": [],
            "changed_bytes_count": 0,
            "total_bytes": len(out_hex) // 2,
            "avalanche_verdict": "error",
        }

    # Optional multi-bit SAC sweep (0..min(sweep_bits, target_bits, 64)-1)
    sac_sweep: Optional[Dict[str, Any]] = None
    n_sweep = max(0, min(int(sweep_bits or 0), min(target_bits, 64)))
    if n_sweep > 0:
        pcts: List[float] = []
        hds: List[int] = []
        for bidx in range(n_sweep):
            sk, si, sp = eff_key, eff_iv, eff_pt
            if eff_target == "key":
                sk, _, _ = _flip_bit_in_hex(eff_key, bidx)
            elif eff_target == "iv":
                si, _, _ = _flip_bit_in_hex(eff_iv, bidx)
            else:
                sp, _, _ = _flip_bit_in_hex(eff_pt, bidx)
            try:
                _, fout, _, _ = _eval_once(
                    sl,
                    key_hex=sk,
                    iv_hex=si,
                    plaintext_hex=sp,
                    variant=eff_var,
                    counter=eff_cnt,
                )
                m = _compute_avalanche_metrics(out_hex, fout)
                pcts.append(float(m["avalanche_pct"]))
                hds.append(int(m["hamming_distance_bits"]))
            except Exception:
                continue
        if pcts:
            mean_pct = round(sum(pcts) / len(pcts), 2)
            sac_sweep = {
                "target": eff_target,
                "bits_tested": len(pcts),
                "mean_avalanche_pct": mean_pct,
                "min_avalanche_pct": min(pcts),
                "max_avalanche_pct": max(pcts),
                "mean_hamming_distance": round(sum(hds) / len(hds), 2),
                "sac_deviation_pct": round(abs(mean_pct - 50.0), 2),
                "per_bit_pcts": pcts,
            }

    matches_kat = bool(
        d.get("ciphertext_hex")
        and eff_key == _clean_hex(d["key_hex"])
        and eff_iv == _clean_hex(d["iv_hex"])
        and eff_pt == _clean_hex(d["plaintext_hex"])
        and (eff_var or "") == (d.get("variant") or "")
        and eff_cnt == int(d.get("counter") or 0)
        and out_hex == _clean_hex(d["ciphertext_hex"])
    )

    return {
        "ok": True,
        "cipher": sl,
        "name": info["name"],
        "family": info["family"],
        "structure": info["structure"],
        "block_bits": info["block_bits"],
        "key_bits": info["key_bits"],
        "rounds": info["rounds"],
        "mode": mode,
        "inputs": {
            "variant": eff_var or "",
            "key_hex": eff_key,
            "iv_hex": eff_iv,
            "plaintext_hex": eff_pt,
            "counter": eff_cnt,
        },
        "output_hex": out_hex,
        "decrypted_hex": dec_hex,
        "roundtrip_ok": rt_ok,
        "matches_official_kat": matches_kat,
        "avalanche": {
            "requested_target": req_target,
            "flip_target": eff_target,
            "fallback_note": fallback_note,
            "flip_bit": eff_bit,
            "target_total_bits": target_bits,
            "original_target_hex": orig_in_hex,
            "flipped_target_hex": flipped_in_hex,
            "flipped_output_hex": flipped_out_hex,
            **av,
        },
        "sac_sweep": sac_sweep,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
