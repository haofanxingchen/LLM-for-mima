"""Regression tests for the 4 blind-verified SymAgent platform bug fixes:
1. griffin.py: irreducible Horst quadratic (ALPHA2=1, BETA2=2, Delta2=-7 non-square mod Goldilocks p)
2. xoodoo_trail.py: true inter-chi linear order rho_west(theta(rho_east(x))), 2r min weight == 8
3. alzette_trail.py: true 4-round Alzette rotation schedule [(31,24),(17,17),(0,31),(24,16)]
4. warp_trail.py: true linear Feistel rule (odd mask invariant, S-box input mask XORed into even)
"""
from __future__ import annotations

import random

from symagent.analysis import alzette_trail, warp_trail, xoodoo_trail
from symagent.ciphers import alzette, griffin, warp


def test_bug1_griffin_irreducible_horst_and_no_singular_collision():
    p = griffin.GOLDILOCKS_P
    disc2 = (griffin.ALPHA2 * griffin.ALPHA2 - 4 * griffin.BETA2) % p
    disc3 = (griffin.ALPHA3 * griffin.ALPHA3 - 4 * griffin.BETA3) % p
    assert pow(disc2, (p - 1) // 2, p) == p - 1
    assert pow(disc3, (p - 1) // 2, p) == p - 1

    # Former singular inputs l2 = -1 mod p must now invert cleanly and produce 3 distinct 12r outputs
    y0, y1 = 0, (p - 1) % p
    x0 = pow(y0, griffin.D_EXP, p)
    x1 = pow(y1, griffin.D_INV, p)
    outs = []
    for c2 in (1, 2, 3):
        st = griffin._mds4_inv([x0, x1, c2, 0], p)
        out = griffin.griffin_permute(st, rounds=12)
        assert griffin.griffin_permute_inv(out, rounds=12) == st
        outs.append(tuple(out))
    assert len(set(outs)) == 3


def test_bug2_xoodoo_trail_linear_order_and_2r_min_weight():
    # Direct bit-by-bit check against rho_west(theta(rho_east(x)))
    def expected_inter_chi(value: int) -> int:
        lanes = [(value >> (32 * i)) & 0xFFFFFFFF for i in range(12)]
        for x in range(4):
            lanes[x + 4] = xoodoo_trail._rol(lanes[x + 4], 1)
        old = lanes[:]
        for x in range(4):
            lanes[x + 8] = xoodoo_trail._rol(old[((x - 2) % 4) + 8], 8)
        p = [lanes[x] ^ lanes[x + 4] ^ lanes[x + 8] for x in range(4)]
        e = [xoodoo_trail._rol(p[(x - 1) % 4], 5) ^ xoodoo_trail._rol(p[(x - 1) % 4], 14) for x in range(4)]
        for x in range(4):
            for y in range(3):
                lanes[x + 4 * y] ^= e[x]
        old = lanes[:]
        for x in range(4):
            lanes[x + 4] = old[((x - 1) % 4) + 4]
        for x in range(4):
            lanes[x + 8] = xoodoo_trail._rol(lanes[x + 8], 11)
        out = 0
        for i, lane in enumerate(lanes):
            out |= (lane & 0xFFFFFFFF) << (32 * i)
        return out

    for b in range(0, 384, 13):
        assert xoodoo_trail.linear(1 << b) == expected_inter_chi(1 << b)

    # Daemen et al. (2018): 2-round Xoodoo minimum differential weight is strictly 8 (not buggy 6)
    res = xoodoo_trail.search(rounds=2, objective="weight", timeout=20.0, workers=4)
    assert res.verified is True
    assert abs(res.probability_log2 - (-8.0)) < 1e-6


def test_bug3_alzette_trail_true_4round_rotation_schedule():
    assert list(alzette_trail.ROTS) == alzette._rounds()
    res = alzette_trail.search(rounds=4, beam_width=20, candidates=8, seed=0)
    assert res.verified is True
    assert len(res.trail) == 4
    for idx, step in enumerate(res.trail):
        rot_y, rot_x = alzette._rounds()[idx]
        dx = int(step["in"][:8], 16)
        dy = int(step["in"][8:], 16)
        ndx = int(step["out"][:8], 16)
        ndy = int(step["out"][8:], 16)
        assert ndy == (dy ^ alzette._ror(ndx, rot_x))
        assert alzette_trail.arx.add_diff_prob(dx, alzette._ror(dy, rot_y), ndx, 32) > 0


def test_bug4_warp_trail_linear_feistel_rule_and_empirical_corr():
    res = warp_trail.search_linear(rounds=5, objective="weight", timeout=20.0, workers=4)
    assert res.verified is True
    for step in res.trail:
        m_in = [int(h, 16) for h in step["input_mask"]]
        m_mid = [int(h, 16) for h in step["after_sbox"]]
        for j in range(16):
            # True linear Feistel: odd-branch mask invariant; S-box input mask XORs into even branch
            assert m_mid[2 * j + 1] == m_in[2 * j + 1]
            sb = step["sboxes"][j]
            assert sb["dout"] == m_in[2 * j + 1]
            assert sb["din"] == (m_in[2 * j] ^ m_mid[2 * j])

    # Empirical check on 5-round WarpCipher (with final PERM matching trail model)
    in_mask = int(res.input_diff, 16)
    out_mask = int(res.output_diff, 16)
    expected_abs_cor = 2.0 ** res.probability_log2

    def warp_5r_with_perm(pt_int: int, key_nibs: list[int]) -> int:
        state = [(pt_int >> (4 * (31 - i))) & 0xF for i in range(32)]
        for r in range(5):
            warp._sbox_key(state, key_nibs, r)
            state[1] ^= warp.RC0[r]
            state[3] ^= warp.RC1[r]
            temp = state[:]
            for i in range(32):
                state[warp.PERM[i]] = temp[i]
        out = 0
        for nib in state:
            out = (out << 4) | nib
        return out

    rng = random.Random(20261227)
    key_nibs = [rng.randrange(16) for _ in range(32)]
    n = 16384
    acc = 0
    for _ in range(n):
        pt = rng.getrandbits(128)
        ct = warp_5r_with_perm(pt, key_nibs)
        par = ((pt & in_mask).bit_count() ^ (ct & out_mask).bit_count()) & 1
        acc += 1 if par == 0 else -1
    emp_abs_cor = abs(acc) / n
    # For optimal 5r linear trail (|cor| >= 0.0625), N=16384 gives z >= 8 >> 4.5
    assert emp_abs_cor > 0.5 * expected_abs_cor
