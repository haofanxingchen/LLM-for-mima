# SymAgent 验证与覆盖报告

> 由 `symagent doctor --verify --out docs/validation.md` 生成。

## 摘要

| 指标 | 数值 |
| --- | ---: |
| validate errors | 0 |
| validate warnings | 0 |
| ciphers | 51 |
| implemented | 51 |
| vector verified ciphers | 51 |
| test vectors | 138 |
| verified vectors | 138 |
| unimplemented ciphers | 0 |
| DB integrity | ok |
| FTS docs | 1162/1162 |
| duplicate paper titles | 0 |

## validate 分组

没有 validate warning。

## 测试向量覆盖

| 算法 | 名称 | 实现 | 向量 | 已验证 | 状态 |
| --- | --- | :---: | ---: | ---: | --- |
| `aes` | AES (Rijndael) | Y | 2 | 2 | verified |
| `alzette` | Alzette | Y | 2 | 2 | verified |
| `ascon` | Ascon | Y | 5 | 5 | verified |
| `belt` | Bel-T | Y | 2 | 2 | verified |
| `blake3` | BLAKE3 | Y | 2 | 2 | verified |
| `camellia` | Camellia | Y | 3 | 3 | verified |
| `chacha20` | ChaCha20 | Y | 2 | 2 | verified |
| `cham` | CHAM | Y | 3 | 3 | verified |
| `clefia` | CLEFIA | Y | 3 | 3 | verified |
| `craft` | CRAFT | Y | 2 | 2 | verified |
| `deoxys-bc` | Deoxys-BC | Y | 2 | 2 | verified |
| `des` | DES | Y | 2 | 2 | verified |
| `gift` | GIFT | Y | 3 | 3 | verified |
| `gimli` | Gimli | Y | 2 | 2 | verified |
| `grain-128` | Grain-128 | Y | 2 | 2 | verified |
| `grain-128aead` | Grain-128AEAD | Y | 2 | 2 | verified |
| `hight` | HIGHT | Y | 2 | 2 | verified |
| `lblock` | LBlock | Y | 2 | 2 | verified |
| `lea` | LEA | Y | 3 | 3 | verified |
| `led` | LED | Y | 2 | 2 | verified |
| `lowmc` | LowMC | Y | 2 | 2 | verified |
| `md5` | MD5 | Y | 2 | 2 | verified |
| `midori` | MIDORI | Y | 2 | 2 | verified |
| `photon` | PHOTON | Y | 2 | 2 | verified |
| `piccolo` | Piccolo | Y | 2 | 2 | verified |
| `poly1305` | Poly1305 | Y | 2 | 2 | verified |
| `poseidon2` | Poseidon2 | Y | 2 | 2 | verified |
| `present` | PRESENT | Y | 3 | 3 | verified |
| `prince` | PRINCE | Y | 3 | 3 | verified |
| `qarma64` | QARMA-64 | Y | 3 | 3 | verified |
| `rectangle` | RECTANGLE | Y | 2 | 2 | verified |
| `salsa20` | Salsa20 | Y | 2 | 2 | verified |
| `serpent` | Serpent | Y | 2 | 2 | verified |
| `sha1` | SHA-1 | Y | 2 | 2 | verified |
| `sha256` | SHA-256 | Y | 4 | 4 | verified |
| `sha3` | SHA-3 / Keccak | Y | 12 | 12 | verified |
| `sha512` | SHA-512 | Y | 6 | 6 | verified |
| `simon` | SIMON | Y | 2 | 2 | verified |
| `siphash` | SipHash | Y | 2 | 2 | verified |
| `skinny` | SKINNY | Y | 5 | 5 | verified |
| `sm3` | SM3 | Y | 3 | 3 | verified |
| `sm4` | SM4 | Y | 2 | 2 | verified |
| `sparx` | SPARX | Y | 3 | 3 | verified |
| `speck` | SPECK | Y | 2 | 2 | verified |
| `tea` | TEA | Y | 5 | 5 | verified |
| `trivium` | Trivium | Y | 2 | 2 | verified |
| `twine` | TWINE | Y | 2 | 2 | verified |
| `warp` | WARP | Y | 2 | 2 | verified |
| `xoodoo` | Xoodoo | Y | 2 | 2 | verified |
| `xtea` | XTEA | Y | 2 | 2 | verified |
| `zuc` | ZUC (祖冲之) | Y | 3 | 3 | verified |
