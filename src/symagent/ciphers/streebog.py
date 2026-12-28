"""Reference implementation of Streebog (GOST R 34.11-2012 / RFC 6986).

Supports Streebog-256 and Streebog-512 using the 12-round 512-bit LPSX
compression function, Kuznyechik/Streebog Pi S-box, 64x64 linear matrix A,
and official RFC 6986 iteration constants C[1..12].
"""
from __future__ import annotations

from typing import Optional

# RFC 6986 Section 6.2 S-box (pi)
STREEBOG_PI = (
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
)

# RFC 6986 Section 6.3 Permutation tau (8x8 byte transpose)
_TAU = tuple((i % 8) * 8 + (i // 8) for i in range(64))

# RFC 6986 Section 6.4 64x64 linear transformation matrix A
_A = (
    0x8E20FAA72BA0B470, 0x47107DDD9B505A38, 0xAD08B0E0C3282D1C, 0xD8045870EF14980E,
    0x6C022C38F90A4C07, 0x3601161CF205268D, 0x1B8E0B0E798C13C8, 0x83478B07B2468764,
    0xA011D380818E8F40, 0x5086E740CE47C920, 0x2843FD2067ADEA10, 0x14AFF010BDD87508,
    0x0AD97808D06CB404, 0x05E23C0468365A02, 0x8C711E02341B2D01, 0x46B60F011A83988E,
    0x90DAB52A387AE76F, 0x486DD4151C3DFDB9, 0x24B86A840E90F0D2, 0x125C354207487869,
    0x092E94218D243CBA, 0x8A174A9EC8121E5D, 0x4585254F64090FA0, 0xACCC9CA9328A8950,
    0x9D4DF05D5F661451, 0xC0A878A0A1330AA6, 0x60543C50DE970553, 0x302A1E286FC58CA7,
    0x18150F14B9EC46DD, 0x0C84890AD27623E0, 0x0642CA05693B9F70, 0x0321658CBA93C138,
    0x86275DF09CE8AAA8, 0x439DA0784E745554, 0xAFC0503C273AA42A, 0xD960281E9D1D5215,
    0xE230140FC0802984, 0x71180A8960409A42, 0xB60C05CA30204D21, 0x5B068C651810A89E,
    0x456C34887A3805B9, 0xAC361A443D1C8CD2, 0x561B0D22900E4669, 0x2B838811480723BA,
    0x9BCF4486248D9F5D, 0xC3E9224312C8C1A0, 0xEFFA11AF0964EE50, 0xF97D86D98A327728,
    0xE4FA2054A80B329C, 0x727D102A548B194E, 0x39B008152ACB8227, 0x9258048415EB419D,
    0x492C024284FBAEC0, 0xAA16012142F35760, 0x550B8E9E21F7A530, 0xA48B474F9EF5DC18,
    0x70A6A56E2440598E, 0x3853DC371220A247, 0x1CA76E95091051AD, 0x0EDD37C48A08A6D8,
    0x07E095624504536C, 0x8D70C431AC02A736, 0xC83862965601DD1B, 0x641C314B2B8EE083,
)

# RFC 6986 Section 6.5 Iteration constants C[1..12] (big-endian 512-bit integers -> reversed byte order for internal LSB-first state)
_C_BE = tuple(
    bytes.fromhex(h)
    for h in (
        "b1085bda1ecadae9ebcb2f81c0657c1f2f6a76432e45d016714eb88d7585c4fc4b7ce09192676901a2422a08a460d31505767436cc744d23dd806559f2a64507",
        "6fa3b58aa99d2f1a4fe39d460f70b5d7f3feea720a232b9861d55e0f16b501319ab5176b12d699585cb561c2db0aa7ca55dda21bd7cbcd56e679047021b19bb7",
        "f574dcac2bce2fc70a39fc286a3d843506f15e5f529c1f8bf2ea7514b1297b7bd3e20fe490359eb1c1c93a376062db09c2b6f443867adb31991e96f50aba0ab2",
        "ef1fdfb3e81566d2f948e1a05d71e4dd488e857e335c3c7d9d721cad685e353fa9d72c82ed03d675d8b71333935203be3453eaa193e837f1220cbebc84e3d12e",
        "4bea6bacad4747999a3f410c6ca923637f151c1f1686104a359e35d7800fffbdbfcd1747253af5a3dfff00b723271a167a56a27ea9ea63f5601758fd7c6cfe57",
        "ae4faeae1d3ad3d96fa4c33b7a3039c02d66c4f95142a46c187f9ab49af08ec6cffaa6b71c9ab7b40af21f66c2bec6b6bf71c57236904f35fa68407a46647d6e",
        "f4c70e16eeaac5ec51ac86febf240954399ec6c7e6bf87c9d3473e33197a93c90992abc52d822c3706476983284a05043517454ca23c4af38886564d3a14d493",
        "9b1f5b424d93c9a703e7aa020c6e41414eb7f8719c36de1e89b4443b4ddbc49af4892bcb929b069069d18d2bd1a5c42f36acc2355951a8d9a47f0dd4bf02e71e",
        "378f5a541631229b944c9ad8ec165fde3a7d3a1b258942243cd955b7e00d0984800a440bdbb2ceb17b2b8a9aa6079c540e38dc92cb1f2a607261445183235adb",
        "abbedea680056f52382ae548b2e4f3f38941e71cff8a78db1fffe18a1b3361039fe76702af69334b7a1e6c303b7652f43698fad1153bb6c374b4c7fb98459ced",
        "7bcd9ed0efc889fb3002c6cd635afe94d8fa6bbbebab076120018021148466798a1d71efea48b9caefbacd1d7d476e98dea2594ac06fd85d6bcaa4cd81f32d1b",
        "378ee767f11631bad21380b00449b17acda43c32bcdf1d77f82012d430219f9b5d80ef9d1891cc86e71da4aa88e12852faf417d5d9b21b9948bc924af11bd720",
    )
)


def _xor512(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _add512_be(a: bytes, b: bytes) -> bytes:
    va = int.from_bytes(a, "big")
    vb = int.from_bytes(b, "big")
    return ((va + vb) & ((1 << 512) - 1)).to_bytes(64, "big")


def _lps(state: bytes) -> bytes:
    # S: byte substitution pi
    s = bytes(STREEBOG_PI[b] for b in state)
    # P: byte transpose tau
    p = bytes(s[_TAU[i]] for i in range(64))
    # L: 8 independent 64-bit vector-matrix multiplications over GF(2)
    out = bytearray(64)
    for w in range(8):
        val = int.from_bytes(p[8 * w:8 * w + 8], "big")
        acc = 0
        for bit in range(64):
            if (val >> (63 - bit)) & 1:
                acc ^= _A[bit]
        out[8 * w:8 * w + 8] = acc.to_bytes(8, "big")
    return bytes(out)


def _E(k: bytes, m: bytes) -> bytes:
    state = _xor512(m, k)
    key = k
    for i in range(12):
        state = _lps(state)
        key = _lps(_xor512(key, _C_BE[i]))
        state = _xor512(state, key)
    return state


def _g_n(n_val: bytes, h: bytes, m: bytes) -> bytes:
    k = _lps(_xor512(h, n_val))
    t = _E(k, m)
    return _xor512(_xor512(t, h), m)


def streebog_digest(data: bytes, digest_bits: int = 256) -> bytes:
    if digest_bits not in (256, 512):
        raise ValueError("Streebog supports 256 or 512 bit digests")
    # RFC 6986 works on big-endian 512-bit integers where message bytes are right-to-left (reversed!)
    h = bytes([0x01] * 64) if digest_bits == 256 else bytes(64)
    n_cnt = bytes(64)
    sigma = bytes(64)
    val_512 = (512).to_bytes(64, "big")

    # Process full 64-byte blocks (little-endian message bytes -> big-endian integer by reversing block)
    pos = 0
    while len(data) - pos >= 64:
        m = data[pos:pos + 64][::-1]
        h = _g_n(n_cnt, h, m)
        n_cnt = _add512_be(n_cnt, val_512)
        sigma = _add512_be(sigma, m)
        pos += 64

    rem = data[pos:]
    rem_bits = (len(rem) * 8).to_bytes(64, "big")
    # Pad: 0^... || 0x01 || rem[::-1] (in big-endian 512-bit representation)
    m_pad = bytes(63 - len(rem)) + b"\x01" + rem[::-1]
    h = _g_n(n_cnt, h, m_pad)
    n_cnt = _add512_be(n_cnt, rem_bits)
    sigma = _add512_be(sigma, m_pad)

    zero = bytes(64)
    h = _g_n(zero, h, n_cnt)
    h = _g_n(zero, h, sigma)

    # RFC 6986 output: MSB 256 bits for Streebog-256, full 512 bits for Streebog-512,
    # converted back from big-endian integer to byte string (reversed).
    if digest_bits == 256:
        return h[:32][::-1]
    return h[::-1]


class StreebogHash:
    """Streebog (GOST R 34.11-2012 / RFC 6986) cryptographic hash function."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Streebog does not take a key")
        self.variant = variant or "Streebog-256"
        self.digest_bits = 512 if "512" in self.variant else 256

    def digest(self, data: bytes) -> bytes:
        return streebog_digest(data, self.digest_bits)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
