# SymAgent 验证与覆盖报告

> 由 `symagent doctor --verify --out docs/validation.md` 生成。

## 摘要

| 指标 | 数值 |
| --- | ---: |
| validate errors | 0 |
| validate warnings | 27 |
| ciphers | 42 |
| implemented | 17 |
| vector verified ciphers | 17 |
| test vectors | 50 |
| verified vectors | 50 |
| unimplemented ciphers | 25 |
| DB integrity | ok |
| FTS docs | 598/598 |
| duplicate paper titles | 0 |
| live vector verification | 50/50 passed |
| failed/skipped vectors | 0 / 0 |

## validate 分组

| 区域 | errors | warnings |
| --- | ---: | ---: |
| `ciphers` | 0 | 25 |
| `standards` | 0 | 2 |

### ciphers

- [warn] cipher without test vectors: alzette
- [warn] cipher without test vectors: ascon
- [warn] cipher without test vectors: camellia
- [warn] cipher without test vectors: cham
- [warn] cipher without test vectors: clefia
- [warn] cipher without test vectors: craft
- [warn] cipher without test vectors: gimli
- [warn] cipher without test vectors: grain-128
- [warn] cipher without test vectors: grain-128aead
- [warn] cipher without test vectors: hight
- [warn] cipher without test vectors: lblock
- [warn] cipher without test vectors: lea
- [warn] cipher without test vectors: led
- [warn] cipher without test vectors: midori
- [warn] cipher without test vectors: photon
- [warn] cipher without test vectors: piccolo
- [warn] cipher without test vectors: prince
- [warn] cipher without test vectors: rectangle
- [warn] cipher without test vectors: skinny
- [warn] cipher without test vectors: sparx
- [warn] cipher without test vectors: trivium
- [warn] cipher without test vectors: twine
- [warn] cipher without test vectors: warp
- [warn] cipher without test vectors: xoodoo
- [warn] cipher without test vectors: zuc

### standards

- [warn] standard not verified: KS X 3246
- [warn] standard not verified: eSTREAM Portfolio

## 测试向量覆盖

| 算法 | 名称 | 实现 | 向量 | 已验证 | 状态 |
| --- | --- | :---: | ---: | ---: | --- |
| `aes` | AES (Rijndael) | Y | 2 | 2 | verified |
| `alzette` | Alzette | N | 0 | 0 | unimplemented |
| `ascon` | Ascon | N | 0 | 0 | unimplemented |
| `camellia` | Camellia | N | 0 | 0 | unimplemented |
| `chacha20` | ChaCha20 | Y | 1 | 1 | verified |
| `cham` | CHAM | N | 0 | 0 | unimplemented |
| `clefia` | CLEFIA | N | 0 | 0 | unimplemented |
| `craft` | CRAFT | N | 0 | 0 | unimplemented |
| `des` | DES | Y | 1 | 1 | verified |
| `gift` | GIFT | Y | 3 | 3 | verified |
| `gimli` | Gimli | N | 0 | 0 | unimplemented |
| `grain-128` | Grain-128 | N | 0 | 0 | unimplemented |
| `grain-128aead` | Grain-128AEAD | N | 0 | 0 | unimplemented |
| `hight` | HIGHT | N | 0 | 0 | unimplemented |
| `lblock` | LBlock | N | 0 | 0 | unimplemented |
| `lea` | LEA | N | 0 | 0 | unimplemented |
| `led` | LED | N | 0 | 0 | unimplemented |
| `md5` | MD5 | Y | 2 | 2 | verified |
| `midori` | MIDORI | N | 0 | 0 | unimplemented |
| `photon` | PHOTON | N | 0 | 0 | unimplemented |
| `piccolo` | Piccolo | N | 0 | 0 | unimplemented |
| `present` | PRESENT | Y | 1 | 1 | verified |
| `prince` | PRINCE | N | 0 | 0 | unimplemented |
| `rectangle` | RECTANGLE | N | 0 | 0 | unimplemented |
| `salsa20` | Salsa20 | Y | 1 | 1 | verified |
| `sha1` | SHA-1 | Y | 2 | 2 | verified |
| `sha256` | SHA-256 | Y | 4 | 4 | verified |
| `sha3` | SHA-3 / Keccak | Y | 12 | 12 | verified |
| `sha512` | SHA-512 | Y | 6 | 6 | verified |
| `simon` | SIMON | Y | 2 | 2 | verified |
| `skinny` | SKINNY | N | 0 | 0 | unimplemented |
| `sm3` | SM3 | Y | 3 | 3 | verified |
| `sm4` | SM4 | Y | 1 | 1 | verified |
| `sparx` | SPARX | N | 0 | 0 | unimplemented |
| `speck` | SPECK | Y | 2 | 2 | verified |
| `tea` | TEA | Y | 5 | 5 | verified |
| `trivium` | Trivium | N | 0 | 0 | unimplemented |
| `twine` | TWINE | N | 0 | 0 | unimplemented |
| `warp` | WARP | N | 0 | 0 | unimplemented |
| `xoodoo` | Xoodoo | N | 0 | 0 | unimplemented |
| `xtea` | XTEA | Y | 2 | 2 | verified |
| `zuc` | ZUC (祖冲之) | N | 0 | 0 | unimplemented |
