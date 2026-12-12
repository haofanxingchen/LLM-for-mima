#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t H[256] = {
    0xB1,0x94,0xBA,0xC8,0x0A,0x08,0xF5,0x3B,0x36,0x6D,0x00,0x8E,0x58,0x4A,0x5D,0xE4,
    0x85,0x04,0xFA,0x9D,0x1B,0xB6,0xC7,0xAC,0x25,0x2E,0x72,0xC2,0x02,0xFD,0xCE,0x0D,
    0x5B,0xE3,0xD6,0x12,0x17,0xB9,0x61,0x81,0xFE,0x67,0x86,0xAD,0x71,0x6B,0x89,0x0B,
    0x5C,0xB0,0xC0,0xFF,0x33,0xC3,0x56,0xB8,0x35,0xC4,0x05,0xAE,0xD8,0xE0,0x7F,0x99,
    0xE1,0x2B,0xDC,0x1A,0xE2,0x82,0x57,0xEC,0x70,0x3F,0xCC,0xF0,0x95,0xEE,0x8D,0xF1,
    0xC1,0xAB,0x76,0x38,0x9F,0xE6,0x78,0xCA,0xF7,0xC6,0xF8,0x60,0xD5,0xBB,0x9C,0x4F,
    0xF3,0x3C,0x65,0x7B,0x63,0x7C,0x30,0x6A,0xDD,0x4E,0xA7,0x79,0x9E,0xB2,0x3D,0x31,
    0x3E,0x98,0xB5,0x6E,0x27,0xD3,0xBC,0xCF,0x59,0x1E,0x18,0x1F,0x4C,0x5A,0xB7,0x93,
    0xE9,0xDE,0xE7,0x2C,0x8F,0x0C,0x0F,0xA6,0x2D,0xDB,0x49,0xF4,0x6F,0x73,0x96,0x47,
    0x06,0x07,0x53,0x16,0xED,0x24,0x7A,0x37,0x39,0xCB,0xA3,0x83,0x03,0xA9,0x8B,0xF6,
    0x92,0xBD,0x9B,0x1C,0xE5,0xD1,0x41,0x01,0x54,0x45,0xFB,0xC9,0x5E,0x4D,0x0E,0xF2,
    0x68,0x20,0x80,0xAA,0x22,0x7D,0x64,0x2F,0x26,0x87,0xF9,0x34,0x90,0x40,0x55,0x11,
    0xBE,0x32,0x97,0x13,0x43,0xFC,0x9A,0x48,0xA0,0x2A,0x88,0x5F,0x19,0x4B,0x09,0xA1,
    0x7E,0xCD,0xA4,0xD0,0x15,0x44,0xAF,0x8C,0xA5,0x84,0x50,0xBF,0x66,0xD2,0xE8,0x8A,
    0xA2,0xD7,0x46,0x52,0x42,0xA8,0xDF,0xB3,0x69,0x74,0xC5,0x51,0xEB,0x23,0x29,0x21,
    0xD4,0xEF,0xD9,0xB4,0x3A,0x62,0x28,0x75,0x91,0x14,0x10,0xEA,0x77,0x6C,0xDA,0x1D
};

static inline uint32_t rotl32(uint32_t x, int r) {
    r &= 31;
    return r ? ((x << r) | (x >> (32 - r))) : x;
}
static inline uint32_t rev(uint32_t x) {
    return ((x & 0xFF) << 24) | ((x & 0xFF00) << 8) | ((x >> 8) & 0xFF00) | (x >> 24);
}
static inline uint32_t g(uint32_t x, int r) {
    uint8_t b[4] = { (uint8_t)(x >> 24), (uint8_t)(x >> 16), (uint8_t)(x >> 8), (uint8_t)x };
    uint32_t y = ((uint32_t)H[b[0]] << 24) | ((uint32_t)H[b[1]] << 16) | ((uint32_t)H[b[2]] << 8) | H[b[3]];
    return rev(rotl32(rev(y), r));
}
static inline uint32_t modadd2(uint32_t a, uint32_t b) {
    uint32_t res = (rev(a) + rev(b)) & 0xFFFFFFFFu;
    return rev(res);
}
static inline uint32_t modadd3(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t res = (rev(a) + rev(b) + rev(c)) & 0xFFFFFFFFu;
    return rev(res);
}
static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void put32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)(x >> 24); p[1] = (uint8_t)(x >> 16); p[2] = (uint8_t)(x >> 8); p[3] = (uint8_t)x;
}

static void encrypt(const uint32_t *k, const uint8_t *in, uint32_t *out, int rounds, int final_perm) {
    uint32_t a = be32(in), b = be32(in + 4), c = be32(in + 8), d = be32(in + 12);
    for (int i = 0; i < rounds; i++) {
        b ^= g(modadd2(a, k[7*i+0]), 5);
        c ^= g(modadd2(d, k[7*i+1]), 21);
        a = rev((uint32_t)(rev(a) - rev(g(modadd2(b, k[7*i+2]), 13))));
        uint32_t e = g(modadd3(b, c, k[7*i+3]), 21) ^ rev((uint32_t)(i + 1));
        b = modadd2(b, e);
        c = rev((uint32_t)(rev(c) - rev(e)));
        d = modadd2(d, g(modadd2(c, k[7*i+4]), 13));
        b ^= g(modadd2(a, k[7*i+5]), 21);
        c ^= g(modadd2(d, k[7*i+6]), 5);
        uint32_t t = a; a = b; b = t;
        t = c; c = d; d = t;
        t = b; b = c; c = t;
    }
    if (final_perm) {
        out[0] = b; out[1] = d; out[2] = a; out[3] = c;
    } else {
        out[0] = a; out[1] = b; out[2] = c; out[3] = d;
    }
}

static uint64_t splitmix64(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <keys> <active-bit-list> <base-seed> <rounds>\n", argv[0]);
        return 1;
    }
    int keys = atoi(argv[1]);
    int rounds = atoi(argv[4]);
    uint64_t start = 0, end = 0;
    int split = 0;
    if (argc >= 7) {
        split = 1;
        start = (uint64_t)strtoull(argv[5], NULL, 10);
        end = (uint64_t)strtoull(argv[6], NULL, 10);
    }
    int active[128], na = 0;
    char *s = strdup(argv[2]);
    for (char *tok = strtok(s, ","); tok; tok = strtok(NULL, ",")) active[na++] = atoi(tok);
    uint64_t seed = (uint64_t)strtoull(argv[3], NULL, 10);
    uint8_t base[16];
    if (seed == 0) {
        memset(base, 0, sizeof(base));
    } else {
        for (int i = 0; i < 16; i++) base[i] = (uint8_t)(splitmix64(&seed) >> 56);
    }
    for (int j = 0; j < na; j++) {
        int b = active[j];
        base[b / 8] &= (uint8_t)~(1u << (7 - (b % 8)));
    }
    uint32_t common[4] = {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
    for (int ki = 0; ki < keys; ki++) {
        uint8_t key[32];
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)(splitmix64(&seed) >> 56);
        uint32_t kw[8], k[56];
        for (int i = 0; i < 8; i++) kw[i] = be32(key + 4*i);
        for (int i = 0; i < 56; i++) k[i] = kw[i % 8];
        uint32_t acc[4] = {0,0,0,0};
        uint64_t total = split ? end : (1ull << na);
        uint64_t first = split ? start : 0;
        for (uint64_t mask = first; mask < total; mask++) {
            uint8_t blk[16];
            memcpy(blk, base, 16);
            for (int j = 0; j < na; j++) {
                if ((mask >> j) & 1ull) {
                    int b = active[j];
                    blk[b / 8] |= (uint8_t)(1u << (7 - (b % 8)));
                }
            }
            uint32_t out[4];
            encrypt(k, blk, out, rounds, 0);
            for (int i = 0; i < 4; i++) acc[i] ^= out[i];
        }
        int common_count = 0;
        if (split) {
            printf("XOR %08x %08x %08x %08x\n", acc[0], acc[1], acc[2], acc[3]);
            return 0;
        }
        for (int i = 0; i < 4; i++) {
            common[i] &= ~acc[i];
            for (int j = 0; j < 32; j++) if (((common[i] >> (31 - j)) & 1u)) common_count++;
        }
        printf("key %d common %d\n", ki, common_count);
        fflush(stdout);
    }
    printf("common bits:");
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 32; j++) {
            if ((common[i] >> (31 - j)) & 1u) printf(" %d", i * 32 + j);
        }
    }
    printf("\n");
    return 0;
}
