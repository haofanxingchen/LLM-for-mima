"""Reference implementation of Grain-128AEADv2.

Grain-128AEADv2 is a 128-bit-key authenticated stream cipher with a
96-bit nonce and a 64-bit tag.  The implementation follows the official
NIST LWC final-round reference code.
"""

from __future__ import annotations


def _bits_lsb(data: bytes) -> list[int]:
    out = []
    for byte in data:
        for shift in range(8):
            out.append((byte >> shift) & 1)
    return out


def _pack_bits_lsb(bits: list[int]) -> bytes:
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def _der_length(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


class Grain128AeadCipher:
    key_sizes = (16,)
    nonce_sizes = (12,)
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Grain-128AEAD key must be 16 bytes")
        if len(nonce) != 12:
            raise ValueError("Grain-128AEAD nonce must be 12 bytes")
        if counter:
            raise ValueError("Grain-128AEAD does not support a counter offset")
        self._key = key
        self._nonce = nonce
        self._reset()

    def _reset(self) -> None:
        key_bits = _bits_lsb(self._key)
        nonce_bits = _bits_lsb(self._nonce)
        self.lfsr = nonce_bits + [1] * 31 + [0]
        self.nfsr = list(key_bits)
        self.auth_acc = [0] * 64
        self.auth_sr = [0] * 64
        self._round = "INIT"
        for _ in range(320):
            self._next_z(0, 0)
        self._round = "ADDKEY"
        for i in range(64):
            self._next_z(key_bits[i], key_bits[64 + i])
        self._round = "NORMAL"
        for i in range(64):
            self.auth_acc[i] = self._next_z(0, 0)
        for i in range(64):
            self.auth_sr[i] = self._next_z(0, 0)

    def _next_h(self) -> int:
        lfsr = self.lfsr
        nfsr = self.nfsr
        return (
            (nfsr[12] & lfsr[8])
            ^ (lfsr[13] & lfsr[20])
            ^ (nfsr[95] & lfsr[42])
            ^ (lfsr[60] & lfsr[79])
            ^ (nfsr[12] & nfsr[95] & lfsr[94])
        )

    def _next_lfsr_fb(self) -> int:
        lfsr = self.lfsr
        return lfsr[96] ^ lfsr[81] ^ lfsr[70] ^ lfsr[38] ^ lfsr[7] ^ lfsr[0]

    def _next_nfsr_fb(self) -> int:
        nfsr = self.nfsr
        return (
            nfsr[96] ^ nfsr[91] ^ nfsr[56] ^ nfsr[26] ^ nfsr[0]
            ^ (nfsr[84] & nfsr[68])
            ^ (nfsr[67] & nfsr[3])
            ^ (nfsr[65] & nfsr[61])
            ^ (nfsr[59] & nfsr[27])
            ^ (nfsr[48] & nfsr[40])
            ^ (nfsr[18] & nfsr[17])
            ^ (nfsr[13] & nfsr[11])
            ^ (nfsr[82] & nfsr[78] & nfsr[70])
            ^ (nfsr[25] & nfsr[24] & nfsr[22])
            ^ (nfsr[95] & nfsr[93] & nfsr[92] & nfsr[88])
        )

    def _shift(self, register: list[int], feedback: int) -> int:
        output = register[0]
        register[:-1] = register[1:]
        register[-1] = feedback
        return output

    def _next_z(self, keybit: int, keybit_64: int) -> int:
        lfsr_fb = self._next_lfsr_fb()
        nfsr_fb = self._next_nfsr_fb()
        y = self._next_h() ^ self.lfsr[93]
        for index in (2, 15, 36, 45, 64, 73, 89):
            y ^= self.nfsr[index]

        if self._round == "INIT":
            lfsr_out = self._shift(self.lfsr, lfsr_fb ^ y)
            self._shift(self.nfsr, nfsr_fb ^ lfsr_out ^ y)
        elif self._round == "ADDKEY":
            lfsr_out = self._shift(self.lfsr, lfsr_fb ^ y ^ keybit_64)
            self._shift(self.nfsr, nfsr_fb ^ lfsr_out ^ y ^ keybit)
        else:
            lfsr_out = self._shift(self.lfsr, lfsr_fb)
            self._shift(self.nfsr, nfsr_fb ^ lfsr_out)
        return y

    def _accumulate(self) -> None:
        for i in range(64):
            self.auth_acc[i] ^= self.auth_sr[i]

    def _auth_shift(self, bit: int) -> None:
        self.auth_sr[:-1] = self.auth_sr[1:]
        self.auth_sr[-1] = bit

    def _process(self, data: bytes, mode: str) -> bytes:
        bits = _bits_lsb(data)
        output = []
        for bit in bits:
            plain_bit = bit
            for half in range(2):
                z = self._next_z(0, 0)
                if half == 0:
                    value = bit ^ z
                    if mode != "auth":
                        output.append(value)
                    if mode == "decrypt":
                        plain_bit = value
                else:
                    if plain_bit:
                        self._accumulate()
                    self._auth_shift(z)
        return _pack_bits_lsb(output) if mode != "auth" else b""

    def encrypt_bytes(self, data: bytes, ad: bytes = b"") -> bytes:
        self._reset()
        self._process(_der_length(len(ad)) + ad, "auth")
        ciphertext = self._process(data, "encrypt")
        self._next_z(0, 0)
        self._accumulate()
        tag = _pack_bits_lsb(self.auth_acc)
        return ciphertext + tag

    def decrypt_bytes(self, data: bytes, ad: bytes = b"") -> bytes:
        if len(data) < 8:
            raise ValueError("Grain-128AEAD ciphertext must include an 8-byte tag")
        self._reset()
        ciphertext, tag = data[:-8], data[-8:]
        self._process(_der_length(len(ad)) + ad, "auth")
        plaintext = self._process(ciphertext, "decrypt")
        self._next_z(0, 0)
        self._accumulate()
        if _pack_bits_lsb(self.auth_acc) != tag:
            raise ValueError("Grain-128AEAD authentication tag mismatch")
        return plaintext

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()

