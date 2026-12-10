# SymAgent 验证与覆盖报告

> 由 `symagent doctor --verify --out docs/validation.md` 生成。

## 摘要

| 指标 | 数值 |
| --- | ---: |
| validate errors | 0 |
| validate warnings | 2 |
| ciphers | 42 |
| implemented | 42 |
| vector verified ciphers | 42 |
| test vectors | 112 |
| verified vectors | 112 |
| unimplemented ciphers | 0 |
| DB integrity | ok |
| FTS docs | 598/598 |
| duplicate paper titles | 0 |
| live vector verification | 112/112 passed |
| failed/skipped vectors | 0 / 0 |

## validate 分组

| 区域 | errors | warnings |
| --- | ---: | ---: |
| `standards` | 0 | 2 |

### standards

- [warn] standard not verified: KS X 3246
- [warn] standard not verified: eSTREAM Portfolio

## 测试向量覆盖

| 算法 | 名称 | 实现 | 向量 | 已验证 | 状态 |
| --- | --- | :---: | ---: | ---: | --- |
| `aes` | AES (Rijndael) | Y | 2 | 2 | verified |
| `alzette` | Alzette | Y | 2 | 2 | verified |
| `ascon` | Ascon | Y | 5 | 5 | verified |
| `camellia` | Camellia | Y | 3 | 3 | verified |
| `chacha20` | ChaCha20 | Y | 1 | 1 | verified |
| `cham` | CHAM | Y | 3 | 3 | verified |
| `clefia` | CLEFIA | Y | 3 | 3 | verified |
| `craft` | CRAFT | Y | 2 | 2 | verified |
| `des` | DES | Y | 1 | 1 | verified |
| `gift` | GIFT | Y | 3 | 3 | verified |
| `gimli` | Gimli | Y | 2 | 2 | verified |
| `grain-128` | Grain-128 | Y | 2 | 2 | verified |
| `grain-128aead` | Grain-128AEAD | Y | 2 | 2 | verified |
| `hight` | HIGHT | Y | 2 | 2 | verified |
| `lblock` | LBlock | Y | 2 | 2 | verified |
| `lea` | LEA | Y | 3 | 3 | verified |
| `led` | LED | Y | 2 | 2 | verified |
| `md5` | MD5 | Y | 2 | 2 | verified |
| `midori` | MIDORI | Y | 2 | 2 | verified |
| `photon` | PHOTON | Y | 2 | 2 | verified |
| `piccolo` | Piccolo | Y | 2 | 2 | verified |
| `present` | PRESENT | Y | 1 | 1 | verified |
| `prince` | PRINCE | Y | 3 | 3 | verified |
| `rectangle` | RECTANGLE | Y | 2 | 2 | verified |
| `salsa20` | Salsa20 | Y | 1 | 1 | verified |
| `sha1` | SHA-1 | Y | 2 | 2 | verified |
| `sha256` | SHA-256 | Y | 4 | 4 | verified |
| `sha3` | SHA-3 / Keccak | Y | 12 | 12 | verified |
| `sha512` | SHA-512 | Y | 6 | 6 | verified |
| `simon` | SIMON | Y | 2 | 2 | verified |
| `skinny` | SKINNY | Y | 5 | 5 | verified |
| `sm3` | SM3 | Y | 3 | 3 | verified |
| `sm4` | SM4 | Y | 1 | 1 | verified |
| `sparx` | SPARX | Y | 3 | 3 | verified |
| `speck` | SPECK | Y | 2 | 2 | verified |
| `tea` | TEA | Y | 5 | 5 | verified |
| `trivium` | Trivium | Y | 2 | 2 | verified |
| `twine` | TWINE | Y | 2 | 2 | verified |
| `warp` | WARP | Y | 2 | 2 | verified |
| `xoodoo` | Xoodoo | Y | 1 | 1 | verified |
| `xtea` | XTEA | Y | 2 | 2 | verified |
| `zuc` | ZUC (祖冲之) | Y | 3 | 3 | verified |
