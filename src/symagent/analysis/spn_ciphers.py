"""SPN descriptors for ciphers with 4-bit S-boxes and GF(2)-linear layers.

The descriptors only cover the *difference* round function.  Key addition and
round constants vanish in XOR differences, so they do not appear here.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import spn
from .gift_diff import P_TABLE_LSB as _GIFT_FORWARD
from ..ciphers import craft as _craft
from ..ciphers import gift as _gift
from ..ciphers import gift_cofb as _gift_cofb
from ..ciphers import klein as _klein
from ..ciphers import led as _led
from ..ciphers import mantis as _mantis
from ..ciphers import midori as _midori
from ..ciphers import noekeon as _noekeon
from ..ciphers import photon as _photon
from ..ciphers import present as _present
from ..ciphers import prince as _prince
from ..ciphers import princev2 as _princev2
from ..ciphers import qarma64 as _qarma64
from ..ciphers import qarmav2 as _qarmav2
from ..ciphers import rectangle as _rectangle
from ..ciphers import serpent as _serpent
from ..ciphers import skinny as _skinny
from ..ciphers import spongent as _spongent


def _inverse_perm(forward: tuple[int, ...]) -> tuple[int, ...]:
    inverse = [0] * len(forward)
    for i, j in enumerate(forward):
        inverse[j] = i
    return tuple(inverse)


def _present_forward() -> tuple[int, ...]:
    return tuple(63 - _present.P_TABLE[63 - i] for i in range(64))


def _rectangle_groups() -> tuple[tuple[int, ...], ...]:
    # Standard row-major state: row b occupies bits 16*(3-b) .. 16*(3-b)+15.
    # Column j uses bit j of each row; bit b of the S-box nibble is row b.
    return tuple(
        tuple(16 * (3 - b) + j for b in range(4))
        for j in range(16)
    )


def _rectangle_perm() -> tuple[int, ...]:
    # ShiftRows rotates row b left by 0/1/12/13 in the standard row-major state.
    shift = (0, 1, 12, 13)
    perm = [0] * 64
    for b in range(4):
        for j in range(16):
            perm[16 * (3 - b) + j] = 16 * (3 - b) + ((j - shift[b]) % 16)
    return tuple(perm)


RECTANGLE = spn.SpnSpec(
    name="RECTANGLE",
    block_bits=64,
    sbox=tuple(_rectangle.SBOX),
    sbox_bits=4,
    perm=_rectangle_perm(),
    groups=_rectangle_groups(),
)


def _skinny_linear(value: int) -> int:
    cells = [(value >> (4 * (15 - i))) & 0xF for i in range(16)]
    cells = [cells[_skinny.P[i]] for i in range(16)]
    _skinny._mix_columns(cells)
    out = 0
    for i, cell in enumerate(cells):
        out |= cell << (4 * (15 - i))
    return out


PRESENT = spn.SpnSpec(
    name="PRESENT",
    block_bits=64,
    sbox=tuple(_present.SBOX),
    sbox_bits=4,
    perm=_inverse_perm(_present_forward()),
)

GIFT = spn.SpnSpec(
    name="GIFT-64",
    block_bits=64,
    sbox=tuple(_gift.SBOX),
    sbox_bits=4,
    perm=_inverse_perm(tuple(_GIFT_FORWARD)),
)

SKINNY64 = spn.SpnSpec(
    name="SKINNY-64",
    block_bits=64,
    sbox=tuple(_skinny.SBOX4),
    sbox_bits=4,
    linear_fn=_skinny_linear,
)


def _led_linear(value: int) -> int:
    b0 = (value >> 32) & 0xFFFFFFFF
    b1 = value & 0xFFFFFFFF
    b0, b1 = _led._shift_rows(b0, b1)
    b0, b1 = _led._mix_columns(b0, b1, _led.MDS)
    return (b0 << 32) | b1


LED = spn.SpnSpec(
    name="LED",
    block_bits=64,
    sbox=tuple(_led.SBOX),
    sbox_bits=4,
    linear_fn=_led_linear,
)


def _midori_linear(value: int) -> int:
    cells = [(value >> (4 * (15 - i))) & 0xF for i in range(16)]
    cells = _midori._shuffle(cells)
    _midori._mix_columns(cells)
    out = 0
    for i, cell in enumerate(cells):
        out |= cell << (4 * (15 - i))
    return out


MIDORI = spn.SpnSpec(
    name="MIDORI-64",
    block_bits=64,
    sbox=tuple(_midori.SBOX),
    sbox_bits=4,
    linear_fn=_midori_linear,
    rounds=16,
    special_final=True,
)


PRINCE = spn.SpnSpec(
    name="PRINCE",
    block_bits=64,
    sbox=tuple(_prince.SBOX),
    sbox_bits=4,
    linear_fn=_prince._m_layer,
)


def _mantis_linear(value: int) -> int:
    cells = [(value >> (60 - 4 * i)) & 0xF for i in range(16)]
    cells = _mantis._permute(cells, _mantis._P)
    cells = _mantis._mix_cols(cells)
    return _mantis._cells_to_int(cells)


MANTIS = spn.SpnSpec(
    name="MANTIS",
    block_bits=64,
    sbox=tuple(_mantis.SBOX),
    sbox_bits=4,
    linear_fn=_mantis_linear,
)


def _qarma64_linear(value: int) -> int:
    cells = _qarma64._to_cells(value)
    cells = [cells[_qarma64.TAU[j]] for j in range(16)]
    cells = _qarma64._mix_columns_m42(cells)
    return _qarma64._from_cells(cells)


QARMA64 = spn.SpnSpec(
    name="QARMA-64",
    block_bits=64,
    sbox=tuple(_qarma64.SIGMA_0),
    sbox_bits=4,
    linear_fn=_qarma64_linear,
)


def _craft_linear(value: int) -> int:
    cells = [(value >> (60 - 4 * i)) & 0xF for i in range(16)]
    _craft._mix_column(cells)
    permuted = [0] * 16
    for i in range(16):
        permuted[_craft.P[i]] = cells[i]
    out = 0
    for c in permuted:
        out = (out << 4) | (c & 0xF)
    return out


CRAFT = spn.SpnSpec(
    name="CRAFT",
    block_bits=64,
    sbox=tuple(_craft.SBOX),
    sbox_bits=4,
    linear_fn=_craft_linear,
)


def _bitslice_128_groups() -> tuple[tuple[int, ...], ...]:
    # 4 x 32-bit words packed as word w in bits [32*w .. 32*w + 31].
    return tuple((j, 32 + j, 64 + j, 96 + j) for j in range(32))


_NOEKEON_SBOX = (7, 10, 2, 12, 4, 8, 15, 0, 5, 9, 1, 14, 3, 13, 11, 6)


def _noekeon_linear(value: int) -> int:
    words = [(value >> (32 * w)) & 0xFFFFFFFF for w in range(4)]
    words = _noekeon._pi2(words)
    words = _noekeon._theta([0, 0, 0, 0], words)
    words = _noekeon._pi1(words)
    return words[0] | (words[1] << 32) | (words[2] << 64) | (words[3] << 96)


NOEKEON = spn.SpnSpec(
    name="NOEKEON",
    block_bits=128,
    sbox=_NOEKEON_SBOX,
    sbox_bits=4,
    linear_fn=_noekeon_linear,
    groups=_bitslice_128_groups(),
)


def _serpent_linear(value: int) -> int:
    words = [(value >> (32 * w)) & 0xFFFFFFFF for w in range(4)]
    words = _serpent._linear_transform(words)
    return words[0] | (words[1] << 32) | (words[2] << 64) | (words[3] << 96)


SERPENT = spn.SpnSpec(
    name="Serpent-S0",
    block_bits=128,
    sbox=tuple(_serpent.SBOXES[0]),
    sbox_bits=4,
    linear_fn=_serpent_linear,
    groups=_bitslice_128_groups(),
)


def _gift128_perm() -> tuple[int, ...]:
    # GIFTb-128 PermBits (used in GIFT-COFB) as exact 128-bit output->input permutation
    forward = [0] * 128
    row_maps = ((0, 3, 2, 1), (1, 0, 3, 2), (2, 1, 0, 3), (3, 2, 1, 0))
    for w in range(4):
        b0, b1, b2, b3 = row_maps[w]
        for bit in range(32):
            img = _gift_cofb._rowperm(1 << bit, b0, b1, b2, b3)
            out_bit = img.bit_length() - 1
            forward[32 * w + bit] = 32 * w + out_bit
    return _inverse_perm(tuple(forward))


GIFT128 = spn.SpnSpec(
    name="GIFTb-128 (GIFT-COFB)",
    block_bits=128,
    sbox=tuple(_gift.SBOX),
    sbox_bits=4,
    perm=_gift128_perm(),
    groups=_bitslice_128_groups(),
)


def _photon144_linear(value: int) -> int:
    # PHOTON-128/16/16 P144 linear layer: ShiftRows + MixColumnsSerial over GF(2^4)
    cells = bytearray(18)
    for idx in range(18):
        cells[idx] = (value >> (8 * (17 - idx))) & 0xFF
    d = _photon.D
    for i in range(1, d):
        packed = (cells[i * 3] << 16) | (cells[i * 3 + 1] << 8) | cells[i * 3 + 2]
        packed = ((packed << (4 * i)) | (packed >> (4 * (d - i)))) & 0xFFFFFF
        cells[i * 3] = (packed >> 16) & 0xFF
        cells[i * 3 + 1] = (packed >> 8) & 0xFF
        cells[i * 3 + 2] = packed & 0xFF
    for col in range(d):
        vector = []
        for row in range(d):
            val = cells[(col + d * row) // 2]
            vector.append((val >> 4) if col % 2 == 0 else (val & 0xF))
        mixed = [0] * d
        for row in range(d):
            acc = 0
            for k in range(d):
                acc ^= _photon._mul(_photon.A144[d * row + k], vector[k])
            mixed[row] = acc
        for row in range(d):
            pos = (col + d * row) // 2
            if col % 2 == 0:
                cells[pos] = (cells[pos] & 0x0F) | (mixed[row] << 4)
            else:
                cells[pos] = (cells[pos] & 0xF0) | mixed[row]
    out = 0
    for b in cells:
        out = (out << 8) | b
    return out


PHOTON144 = spn.SpnSpec(
    name="PHOTON-144",
    block_bits=144,
    sbox=tuple(_photon.SBOX),
    sbox_bits=4,
    linear_fn=_photon144_linear,
)

SPONGENT88 = spn.SpnSpec(
    name="Spongent-pi[88]",
    block_bits=88,
    sbox=tuple(_spongent.SBOX),
    sbox_bits=4,
    perm=_inverse_perm(_spongent.spongent_p_layer_map(88)),
)

KLEIN64 = spn.SpnSpec(
    name="KLEIN-64",
    block_bits=64,
    sbox=tuple(_klein.SBOX),
    sbox_bits=4,
    linear_fn=_klein.klein_linear_layer,
)

PRINCEV2 = spn.SpnSpec(
    name="PRINCEv2",
    block_bits=64,
    sbox=tuple(_princev2.SBOX),
    sbox_bits=4,
    linear_fn=_prince._m_layer,
)

QARMAV2 = spn.SpnSpec(
    name="QARMAv2-64",
    block_bits=64,
    sbox=tuple(_qarmav2.SBOX),
    sbox_bits=4,
    linear_fn=_qarmav2.qarmav2_linear_layer,
)

from ..ciphers import joltik as _joltik


def _joltik_linear_layer(state: int) -> int:
    nibs = [(state >> (60 - 4 * i)) & 0xF for i in range(16)]
    sr = [nibs[idx] for idx in _joltik._SR]
    mc = _joltik._mix_columns(sr)
    out = 0
    for n in mc:
        out = (out << 4) | (n & 0xF)
    return out


JOLTIK64 = spn.SpnSpec(
    name="Joltik-BC-64",
    block_bits=64,
    sbox=tuple(_joltik.SBOX),
    sbox_bits=4,
    linear_fn=_joltik_linear_layer,
)

from ..ciphers import pride as _pride
from ..ciphers import orthros as _orthros
from ..ciphers import forkskinny as _forkskinny
from ..ciphers import spook as _spook
from ..ciphers import saturnin as _saturnin

PRIDE64 = spn.SpnSpec(
    name="PRIDE-64",
    block_bits=64,
    sbox=tuple(_pride.SBOX),
    sbox_bits=4,
    linear_fn=_pride.linear_layer_int,
)


def _orthros_b0_linear(value: int) -> int:
    """Orthros-128 Branch-0 GF(2)-linear layer: nibble permutation P_n + 8x M_4 column mix."""
    nibbles = [(value >> (4 * i)) & 0xF for i in range(32)]
    nibbles = [nibbles[_orthros._PN_B0[i]] for i in range(32)]
    out = 0
    for g in range(8):
        base = 4 * g
        a, b, c, d = nibbles[base], nibbles[base + 1], nibbles[base + 2], nibbles[base + 3]
        t = a ^ b ^ c ^ d
        out |= (t ^ a) << (4 * base)
        out |= (t ^ b) << (4 * (base + 1))
        out |= (t ^ c) << (4 * (base + 2))
        out |= (t ^ d) << (4 * (base + 3))
    return out


ORTHROS128 = spn.SpnSpec(
    name="Orthros-128 (Branch 0)",
    block_bits=128,
    sbox=tuple(_orthros.SBOX),
    sbox_bits=4,
    linear_fn=_orthros_b0_linear,
)


def _forkskinny64_linear(value: int) -> int:
    """ForkSkinny-64-192 round linear layer: ShiftRows + SKINNY-64 MixColumns."""
    s = [(value >> (60 - 4 * i)) & 0xF for i in range(16)]
    sr = [
        s[0], s[1], s[2], s[3],
        s[7], s[4], s[5], s[6],
        s[10], s[11], s[8], s[9],
        s[13], s[14], s[15], s[12],
    ]
    out_cells = [0] * 16
    for c in range(4):
        r0, r1, r2, r3 = sr[c], sr[4 + c], sr[8 + c], sr[12 + c]
        out_cells[c] = r0 ^ r2 ^ r3
        out_cells[4 + c] = r0
        out_cells[8 + c] = r1 ^ r2
        out_cells[12 + c] = r0 ^ r2
    out = 0
    for n in out_cells:
        out = (out << 4) | (n & 0xF)
    return out


FORKSKINNY64 = spn.SpnSpec(
    name="ForkSkinny-64",
    block_bits=64,
    sbox=tuple(_forkskinny.SBOX4),
    sbox_bits=4,
    linear_fn=_forkskinny64_linear,
)


def _spook_linear(value: int) -> int:
    """Spook / Clyde-128 bitsliced 64-bit L-box pair linear diffusion."""
    s0 = (value >> 0) & 0xFFFFFFFF
    s1 = (value >> 32) & 0xFFFFFFFF
    s2 = (value >> 64) & 0xFFFFFFFF
    s3 = (value >> 96) & 0xFFFFFFFF
    a0, a1 = _spook._lbox_pair(s0, s1)
    a2, a3 = _spook._lbox_pair(s2, s3)
    return a0 | (a1 << 32) | (a2 << 64) | (a3 << 96)


SPOOK128 = spn.SpnSpec(
    name="Spook (Clyde-128)",
    block_bits=128,
    sbox=tuple(_spook.SBOX),
    sbox_bits=4,
    linear_fn=_spook_linear,
    groups=_bitslice_128_groups(),
)


def _saturnin64_linear(value: int) -> int:
    """Saturnin 64-bit 4x4 slice linear layer: SR_slice + 4-column GF(2^4) MDS (BN=5)."""
    st = [(value >> (4 * i)) & 0xF for i in range(16)]
    sr = [0] * 16
    for y in range(4):
        for x in range(4):
            sr[4 * y + ((x + y) % 4)] = st[4 * y + x]
    out_nibs = [0] * 16
    for x in range(4):
        a, b, c, d = _saturnin._mds_4nibs(sr[x], sr[4 + x], sr[8 + x], sr[12 + x])
        out_nibs[x], out_nibs[4 + x], out_nibs[8 + x], out_nibs[12 + x] = a, b, c, d
    out = 0
    for i, n in enumerate(out_nibs):
        out |= (n & 0xF) << (4 * i)
    return out


SATURNIN64 = spn.SpnSpec(
    name="Saturnin-64-Slice",
    block_bits=64,
    sbox=tuple(_saturnin.SIGMA_0),
    sbox_bits=4,
    linear_fn=_saturnin64_linear,
)

SPECS = {
    "rectangle": RECTANGLE,
    "skinny": SKINNY64,
    "led": LED,
    "midori": MIDORI,
    "prince": PRINCE,
    "mantis": MANTIS,
    "qarma64": QARMA64,
    "craft": CRAFT,
    "noekeon": NOEKEON,
    "serpent": SERPENT,
    "gift-cofb": GIFT128,
    "photon": PHOTON144,
    "spongent": SPONGENT88,
    "klein": KLEIN64,
    "princev2": PRINCEV2,
    "qarmav2": QARMAV2,
    "joltik": JOLTIK64,
    "pride": PRIDE64,
    "orthros": ORTHROS128,
    "forkskinny": FORKSKINNY64,
    "spook": SPOOK128,
    "saturnin": SATURNIN64,
}

DIVISION_SPECS = {
    "present": PRESENT,
    "gift": GIFT,
    "rectangle": RECTANGLE,
    "gift-cofb": GIFT128,
    "spongent": SPONGENT88,
}

ALL_SPN_SPECS = {
    "present": PRESENT,
    "gift": GIFT,
    "rectangle": RECTANGLE,
    "skinny": SKINNY64,
    "led": LED,
    "midori": MIDORI,
    "prince": PRINCE,
    "mantis": MANTIS,
    "qarma64": QARMA64,
    "craft": CRAFT,
    "noekeon": NOEKEON,
    "serpent": SERPENT,
    "gift-cofb": GIFT128,
    "photon": PHOTON144,
    "spongent": SPONGENT88,
    "klein": KLEIN64,
    "princev2": PRINCEV2,
    "qarmav2": QARMAV2,
    "joltik": JOLTIK64,
    "pride": PRIDE64,
    "orthros": ORTHROS128,
    "forkskinny": FORKSKINNY64,
    "spook": SPOOK128,
    "saturnin": SATURNIN64,
}


def search(cipher: str, rounds: int, **kwargs: Any) -> spn.SpnResult:
    spec = SPECS[cipher.lower()]
    result = spn.search(spec, rounds, **kwargs)
    return result


def verify_trail(cipher: str, trail: list[Dict[str, Any]],
                 rounds: Optional[int] = None) -> Dict[str, Any]:
    spec = SPECS[cipher.lower()]
    return spn.verify_trail(spec, trail, rounds)


def search_linear(cipher: str, rounds: int, **kwargs: Any) -> spn.SpnResult:
    spec = SPECS[cipher.lower()]
    return spn.search_linear(spec, rounds, **kwargs)


def verify_linear_trail(cipher: str, trail: list[Dict[str, Any]],
                        rounds: Optional[int] = None) -> Dict[str, Any]:
    spec = SPECS[cipher.lower()]
    return spn.verify_linear_trail(spec, trail, rounds)
