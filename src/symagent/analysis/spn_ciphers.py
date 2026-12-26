"""SPN descriptors for ciphers with 4-bit S-boxes and GF(2)-linear layers.

The descriptors only cover the *difference* round function.  Key addition and
round constants vanish in XOR differences, so they do not appear here.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import spn
from .gift_diff import P_TABLE_LSB as _GIFT_FORWARD
from ..ciphers import gift as _gift
from ..ciphers import led as _led
from ..ciphers import midori as _midori
from ..ciphers import present as _present
from ..ciphers import prince as _prince
from ..ciphers import rectangle as _rectangle
from ..ciphers import skinny as _skinny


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

SPECS = {
    "rectangle": RECTANGLE,
    "skinny": SKINNY64,
    "led": LED,
    "midori": MIDORI,
    "prince": PRINCE,
}

DIVISION_SPECS = {
    "present": PRESENT,
    "gift": GIFT,
    "rectangle": RECTANGLE,
}

ALL_SPN_SPECS = {
    "present": PRESENT,
    "gift": GIFT,
    "rectangle": RECTANGLE,
    "skinny": SKINNY64,
    "led": LED,
    "midori": MIDORI,
    "prince": PRINCE,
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
