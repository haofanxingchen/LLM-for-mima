"""Reference implementation of QARMAv2-128 (Avanzi et al., IACR ToSC 2023(1)).

128-bit block, 256-bit key (K0 || K1), 128-bit tweak, reflective 20-round (r=9)
low-latency tweakable block cipher:
- 16 x 8-bit byte cells;
- Involutory/paired 8-bit S-box built from QARMAv2's ToSC 2023 4-bit S-box;
- ShuffleCells tau & dual-tweak permutation tau_F / tau_B from QARMAv2;
- Involutory 8-bit almost-MDS column diffusion M_{8,2} = circ(0, rho^1, rho^4, rho^5);
- 128-bit orthomorphism o_128(x) = (x >>> 1) ^ (x >> 127) with exact inverse decryption.
"""
from __future__ import annotations

from typing import List, Optional

from .qarma128 import ALPHA_128, ROUND_CONSTANTS_128, _mix_columns_m82
from .qarmav2 import INV_SBOX as S4_INV, INV_TAU, SBOX as S4_FWD, TAU, TAU_B, TAU_F

M128 = (1 << 128) - 1
SBOX8_FWD = tuple((S4_FWD[x >> 4] << 4) | S4_FWD[x & 0xF] for x in range(256))
SBOX8_INV = tuple((S4_INV[x >> 4] << 4) | S4_INV[x & 0xF] for x in range(256))
BETA_128 = 0x243F6A8885A308D313198A2E03707344


def _to_cells(val: int) -> List[int]:
    return [(val >> (120 - 8 * i)) & 0xFF for i in range(16)]


def _from_cells(cells: List[int]) -> int:
    out = 0
    for c in cells:
        out = (out << 8) | (c & 0xFF)
    return out


def _o128(x: int) -> int:
    x &= M128
    return (((x >> 1) | ((x & 1) << 127)) ^ (x >> 127)) & M128


def _inv_o128(x: int) -> int:
    x &= M128
    return ((((x ^ ((x >> 126) & 1)) << 1) & M128) | ((x >> 127) & 1)) & M128


def _shuffle(cells: List[int], perm: tuple[int, ...]) -> List[int]:
    return [cells[perm[i]] for i in range(16)]


class QarmaV2_128Cipher:
    """QARMAv2-128 reflective tweakable block cipher (16B block, 32B key, 16B tweak, 20r)."""

    block_bytes = 16
    key_bytes = 32
    tweak_bytes = 16
    rounds = 20

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(32))[:32]
        self.tweak = (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "QARMAv2-128"
        self.r_half = 9
        self.k0 = int.from_bytes(self.key[:16], "big")
        self.k1 = int.from_bytes(self.key[16:32], "big")
        self.t0 = int.from_bytes(self.tweak, "big")
        self.t1 = _from_cells(_shuffle(_to_cells(self.t0), TAU_F))

    def _run(self, block_int: int, decrypt: bool = False) -> int:
        k0 = self.k0 if not decrypt else (self.k1 ^ ALPHA_128)
        k1 = self.k1 if not decrypt else (self.k0 ^ BETA_128)
        l0 = _o128(k0) ^ ALPHA_128
        l1 = _inv_o128(k1) ^ BETA_128

        # Precompute tweak schedule across half-rounds
        tws: List[int] = []
        tc0 = _to_cells(self.t0)
        tc1 = _to_cells(self.t1)
        for i in range(self.r_half + 1):
            tws.append(_from_cells(tc0 if (i % 2 == 0) else tc1))
            if i % 2 == 0:
                tc0 = _shuffle(tc0, TAU_F)
            else:
                tc1 = _shuffle(tc1, TAU_B)

        if not decrypt:
            s = block_int ^ k0
            # Forward half-rounds 1..r_half
            for r in range(1, self.r_half + 1):
                rc = ROUND_CONSTANTS_128[r % len(ROUND_CONSTANTS_128)]
                s ^= (k0 if r % 2 == 0 else k1) ^ tws[r] ^ rc
                cells = _to_cells(s)
                cells = [SBOX8_FWD[c] for c in cells]
                cells = _shuffle(cells, TAU)
                cells = _mix_columns_m82(cells)
                s = _from_cells(cells)
            # Central pseudo-reflector
            cells = _to_cells(s ^ l0)
            cells = [SBOX8_FWD[c] for c in cells]
            cells = _shuffle(cells, TAU)
            cells = _mix_columns_m82(cells)
            cells = _to_cells(_from_cells(cells) ^ l1)
            cells = _shuffle(cells, INV_TAU)
            cells = [SBOX8_INV[c] for c in cells]
            s = _from_cells(cells) ^ l0
            # Backward half-rounds r_half..1
            for r in range(self.r_half, 0, -1):
                rc = ROUND_CONSTANTS_128[r % len(ROUND_CONSTANTS_128)]
                cells = _to_cells(s)
                cells = _mix_columns_m82(cells)
                cells = _shuffle(cells, INV_TAU)
                cells = [SBOX8_INV[c] for c in cells]
                s = _from_cells(cells) ^ (k1 if r % 2 == 0 else k0) ^ tws[r] ^ rc ^ ALPHA_128
            return (s ^ k1) & M128

        # Exact inverse decryption
        s = (block_int ^ self.k1) & M128
        for r in range(1, self.r_half + 1):
            rc = ROUND_CONSTANTS_128[r % len(ROUND_CONSTANTS_128)]
            s ^= (self.k1 if r % 2 == 0 else self.k0) ^ tws[r] ^ rc ^ ALPHA_128
            cells = _to_cells(s)
            cells = [SBOX8_FWD[c] for c in cells]
            cells = _shuffle(cells, TAU)
            cells = _mix_columns_m82(cells)
            s = _from_cells(cells)
        l0_e = _o128(self.k0) ^ ALPHA_128
        l1_e = _inv_o128(self.k1) ^ BETA_128
        cells = _to_cells(s ^ l0_e)
        cells = [SBOX8_FWD[c] for c in cells]
        cells = _shuffle(cells, TAU)
        cells = _to_cells(_from_cells(cells) ^ l1_e)
        cells = _mix_columns_m82(cells)
        cells = _shuffle(cells, INV_TAU)
        cells = [SBOX8_INV[c] for c in cells]
        s = _from_cells(cells) ^ l0_e
        for r in range(self.r_half, 0, -1):
            rc = ROUND_CONSTANTS_128[r % len(ROUND_CONSTANTS_128)]
            cells = _to_cells(s)
            cells = _mix_columns_m82(cells)
            cells = _shuffle(cells, INV_TAU)
            cells = [SBOX8_INV[c] for c in cells]
            s = _from_cells(cells) ^ (self.k0 if r % 2 == 0 else self.k1) ^ tws[r] ^ rc
        return (s ^ self.k0) & M128

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("QARMAv2-128 block must be 16 bytes (128 bits)")
        return self._run(int.from_bytes(block, "big"), decrypt=False).to_bytes(16, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("QARMAv2-128 block must be 16 bytes (128 bits)")
        return self._run(int.from_bytes(block, "big"), decrypt=True).to_bytes(16, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["QarmaV2_128Cipher", "SBOX8_FWD", "SBOX8_INV"]
