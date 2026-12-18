"""Self-similarity / slide-attack structural probes for AES-128.

Slide attacks (and related self-similarity/reflection ideas) require a cipher
whose round transformation repeats with the same key or with a short key
schedule period.  AES-128 has ten distinct round keys and a non-periodic key
schedule (Rcon changes each round), so this module audits the only possible
local self-similarities: fixed points of one AES-128 key-schedule update
(``K_r = K_{r-1}``).

For each expansion round r = 1..10, fixed-point equations

    temp = SubWord(RotWord(w3)) xor Rcon_r = 0
    n0 = w0 xor temp = w0
    n1 = w1 xor n0 = w1
    n2 = w2 xor n1 = w2
    n3 = w3 xor n2 = w3

force w0 = w1 = w2 = 0 and w3 = [0x52, InvSBox[Rcon_r], 0x52, 0x52] (InvSBox[0]
= 0x52), giving exactly one fixed round-key state per expansion round and hence
exactly one master key (per r) with K_{r-1} = K_r.  Because the ten fixed states
differ in their Rcon byte, no key has three consecutive equal round keys; the
maximum is two, and the weak-key class has size 10 out of 2^128.  This is far
too small for a practical slide/key-recovery attack and does not extend to 10
rounds.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List

from ..ciphers import aes

INV_SBOX = aes.INV_SBOX
RCON = aes.RCON


def _fixed_round_key_state(rc: int) -> bytes:
    # w0=w1=w2=0; w3 must satisfy SubWord(RotWord(w3)) = [rc, 0, 0, 0].
    # temp[j] = SBOX[w3[(j+1)%4]] => w3[0]=inv(0), w3[1]=inv(rc),
    # w3[2]=inv(0), w3[3]=inv(0).
    return bytes(12) + bytes([INV_SBOX[0], INV_SBOX[rc], INV_SBOX[0], INV_SBOX[0]])


def self_similarity_probe() -> Dict[str, Any]:
    t0 = time.time()
    entries: List[Dict[str, Any]] = []
    fixed_states: List[bytes] = []
    masters: List[bytes] = []
    for r in range(1, 11):
        target = _fixed_round_key_state(RCON[r - 1])
        fixed_states.append(target)
        if r == 1:
            master = target
        else:
            master = aes.invert_key_schedule_128(target, r - 1)
        masters.append(master)
        round_keys = aes.expand_key(master, 10)
        equal_pairs = [i for i in range(10) if round_keys[i] == round_keys[i + 1]]
        target_matches = bool(
            round_keys[r - 1] == target and round_keys[r] == target
        )
        entries.append({
            "expansion_round": r,
            "rcon_hex": f"{RCON[r - 1]:02x}",
            "fixed_round_key_state_hex": target.hex(),
            "master_key_hex": master.hex(),
            "round_keys_equal_pair_indices": equal_pairs,
            "round_key_r_minus_1_matches_fixed_state": bool(round_keys[r - 1] == target),
            "round_key_r_matches_fixed_state": bool(round_keys[r] == target),
            "verified": bool(target_matches and equal_pairs == [r - 1]),
        })
    distinct_states = len({s.hex() for s in fixed_states})
    distinct_masters = len({m.hex() for m in masters})
    max_equal_run = 1
    for entry in entries:
        if entry["round_keys_equal_pair_indices"]:
            max_equal_run = max(max_equal_run, 2)
    # Three consecutive equal round keys require a round-key state fixed by two
    # different expansion updates F_r and F_{r+1}; distinct fixed states forbid it.
    no_three_equal_round_keys = bool(distinct_states == 10)
    weak_class_fraction_log2 = round(math.log2(10.0) - 128.0, 6)
    verified = bool(
        all(entry["verified"] for entry in entries)
        and distinct_states == 10
        and distinct_masters == 10
        and no_three_equal_round_keys
        and max_equal_run == 2
        and weak_class_fraction_log2 < -120.0
    )
    boundary = (
        "Key-schedule self-similarity / slide audit only: AES-128 has exactly "
        "10 weak master keys (one per expansion round r=1..10) with a single "
        "equal consecutive round-key pair K_{r-1}=K_r (fixed point of one "
        "key-schedule update); Rcon makes the 10 fixed round-key states distinct, "
        "so no key has 3 consecutive equal round keys and no periodic key "
        "schedule exists across 10 rounds. The weak-key class size is 10/2^128 "
        "(about 2^-124.68), and AES's final round omits MixColumns, so slide/"
        "reflection attacks are not transferable to standard 10-round AES-128. "
        "This is not key recovery."
    )
    return {
        "probe": "key_schedule_fixed_points_and_slide_audit",
        "source_domain": "slide attacks / self-similarity cryptanalysis (block ciphers with repeated round keys)",
        "fixed_point_entries": entries,
        "weak_key_count": len(masters),
        "distinct_fixed_round_key_states": distinct_states,
        "distinct_weak_master_keys": distinct_masters,
        "max_consecutive_equal_round_keys": max_equal_run,
        "no_three_equal_round_keys": no_three_equal_round_keys,
        "weak_key_class_size": 10,
        "weak_key_class_fraction_log2": weak_class_fraction_log2,
        "periodic_key_schedule_for_10_rounds": False,
        "slide_attack_transferable": False,
        "final_round_mixcolumns_present": False,
        "verified": verified,
        "practical_10_round_blackbox_break": False,
        "elapsed_seconds": round(time.time() - t0, 3),
        "boundary": boundary,
    }
