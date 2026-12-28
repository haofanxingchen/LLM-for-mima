"""Reference implementation of MD2 message-digest algorithm (IETF RFC 1319).

128-bit byte-oriented hash function with 16-byte checksum block and 18-round
pi-table permutation, matching all RFC 1319 Section 5 official test vectors
bit-for-bit.
"""

from __future__ import annotations

from typing import Optional

# RFC 1319 Section 3.4 256-byte random permutation constructed from digits of pi
_S = [
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19,
    98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
    30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18,
    190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
    169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33,
    128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
    255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198,
    79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
    69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2,
    27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
    85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38,
    44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
    106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74,
    120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
    242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10,
    49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
]


def md2_digest(msg: bytes) -> bytes:
    """Compute the 16-byte RFC 1319 MD2 message digest."""
    pad_len = 16 - (len(msg) % 16)
    padded = msg + bytes([pad_len] * pad_len)

    # Append 16-byte checksum
    c = [0] * 16
    l_val = 0
    for off in range(0, len(padded), 16):
        for j in range(16):
            b = padded[off + j]
            c[j] ^= _S[b ^ l_val]
            l_val = c[j]
    full = padded + bytes(c)

    # Process 16-byte blocks with 18-round byte permutation
    x = [0] * 48
    for off in range(0, len(full), 16):
        for j in range(16):
            x[16 + j] = full[off + j]
            x[32 + j] = x[16 + j] ^ x[j]
        t = 0
        for j in range(18):
            for k in range(48):
                t = x[k] ^ _S[t]
                x[k] = t
            t = (t + j) & 0xFF
    return bytes(x[:16])


class Md2Hash:
    """RFC 1319 MD2 hash adapter for SymAgent."""

    block_bytes = 16

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "MD2"

    def digest(self, msg: bytes) -> bytes:
        return md2_digest(msg)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
