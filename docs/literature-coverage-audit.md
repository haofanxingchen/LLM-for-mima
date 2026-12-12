# Literature / attack coverage audit

> Generated from the KB.  `stale_attack_literature` means the latest attack
> source is older than 2024; it is a collection hint, not proof that no recent
> work exists.  `no_attack_source` means the attack rows have no paper link.

| Cipher | Papers | Attack sources | Attacks | Verified | Latest attack | Latest paper | Types | Flags |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `alzette` | 2 | 1 | 1 | 1 | 2023 | 2026 | differential-linear | stale_attack_literature |
| `belt` | 6 | 4 | 5 | 4 | 2019 | 2026 | differential, fault, integral-ic1, integral-ic2, related-key-differential | stale_attack_literature |
| `camellia` | 4 | 2 | 2 | 1 | 2014 | 2026 | impossible-differential | stale_attack_literature |
| `chacha20` | 1 | 3 | 3 | 1 | 2023 | 2025 | differential, differential-linear | stale_attack_literature |
| `clefia` | 2 | 1 | 1 | 1 | 2014 | 2024 | impossible-differential | stale_attack_literature |
| `des` | 7 | 3 | 3 | 1 | 2018 | 2026 | differential, linear, linear-methodology | stale_attack_literature |
| `gimli` | 3 | 1 | 1 | 1 | 2017 | 2024 | meet-in-the-middle | stale_attack_literature |
| `grain-128` | 2 | 1 | 1 | 1 | 2011 | 2026 | cube | stale_attack_literature |
| `grain-128aead` | 2 | 2 | 2 | 2 | 2021 | 2026 | cube | stale_attack_literature |
| `hight` | 6 | 3 | 3 | 1 | 2018 | 2026 | biclique, impossible-differential, integral | stale_attack_literature |
| `lblock` | 3 | 1 | 1 | 1 | 2014 | 2024 | impossible-differential | stale_attack_literature |
| `lea` | 7 | 2 | 2 | 1 | 2020 | 2026 | boomerang, differential | stale_attack_literature |
| `led` | 3 | 1 | 1 | 1 | 2015 | 2024 | differential | stale_attack_literature |
| `md5` | 7 | 4 | 4 | 3 | 2016 | 2026 | collision, preimage, second-preimage | stale_attack_literature |
| `midori` | 3 | 1 | 1 | 1 | 2015 | 2026 | meet-in-the-middle | stale_attack_literature |
| `photon` | 2 | 1 | 1 | 1 | 2011 | 2024 | zero-sum | stale_attack_literature |
| `prince` | 3 | 1 | 1 | 1 | 2015 | 2026 | biclique | stale_attack_literature |
| `rectangle` | 9 | 2 | 2 | 2 | 2022 | 2024 | differential, integral | stale_attack_literature |
| `sha1` | 4 | 2 | 2 | 2 | 2017 | 2025 | collision, second-preimage | stale_attack_literature |
| `sha512` | 5 | 3 | 3 | 3 | 2016 | 2026 | boomerang, collision, second-preimage | stale_attack_literature |
| `sparx` | 1 | 1 | 1 | 1 | 2018 | 2026 | rectangle | stale_attack_literature |
| `tea` | 2 | 1 | 1 | 1 | 2011 | 2026 | impossible-differential | stale_attack_literature |
| `twine` | 4 | 2 | 2 | 1 | 2012 | 2026 | biclique, impossible-differential | stale_attack_literature |
| `xoodoo` | 5 | 1 | 1 | 1 | 2019 | 2025 | conditional-cube | stale_attack_literature |
| `xtea` | 2 | 1 | 1 | 1 | 2011 | 2026 | impossible-differential | stale_attack_literature |
| `zuc` | 3 | 2 | 2 | 2 | 2021 | 2025 | differential, linear | stale_attack_literature |
| `aes` | 0 | 5 | 8 | 6 | 2026 | - | biclique, boomerang, impossible-differential, linear, meet-in-the-middle | - |
| `ascon` | 16 | 5 | 5 | 2 | 2024 | 2026 | conditional-cube, cube, preimage, zero-sum | - |
| `cham` | 3 | 2 | 2 | 1 | 2024 | 2024 | differential, differential-linear | - |
| `craft` | 8 | 3 | 3 | 1 | 2026 | 2026 | differential, dissection | - |
| `gift` | 21 | 10 | 11 | 7 | 2026 | 2026 | boomerang, differential, differential-linear, integral, linear, rectangle | - |
| `piccolo` | 4 | 3 | 3 | 1 | 2025 | 2025 | biclique, differential-mitm, meet-in-the-middle | - |
| `present` | 62 | 12 | 17 | 16 | 2026 | 2026 | biclique, differential, differential-linear, impossible-differential, improbable-differential, integral, linear, statistical-saturation, truncated-differential | - |
| `salsa20` | 1 | 1 | 1 | 1 | 2025 | 2025 | probabilistic-neutral-bits | - |
| `sha256` | 5 | 5 | 5 | 2 | 2026 | 2026 | collision, preimage, second-preimage | - |
| `sha3` | 0 | 6 | 12 | 10 | 2026 | - | collision, near-collision, preimage | - |
| `simon` | 11 | 7 | 17 | 16 | 2026 | 2026 | differential, integral, linear, neural-differential, rectangle, zero-correlation-linear | - |
| `skinny` | 14 | 6 | 8 | 4 | 2025 | 2026 | impossible-differential, neural-integral, rectangle, zero-correlation-linear | - |
| `sm3` | 4 | 3 | 3 | 1 | 2026 | 2026 | boomerang, collision, preimage | - |
| `sm4` | 5 | 7 | 7 | 7 | 2026 | 2026 | differential, impossible-differential, integral, linear | - |
| `speck` | 10 | 6 | 14 | 11 | 2024 | 2026 | boomerang, differential, neural-differential | - |
| `trivium` | 6 | 5 | 7 | 4 | 2025 | 2026 | cube | - |
| `warp` | 6 | 4 | 6 | 5 | 2024 | 2024 | differential, impossible-differential, integral, rectangle, zero-correlation-linear | - |

Flagged ciphers: **26/43**

## Checked notes

- `belt`: BelT: 2015 fault, 2018 integral + related-key (related-key later invalidated by 2019 differential paper), 2019 differential, 2021 PhD thesis, 2026 specification translation. Searches on 2026-12-12 found no 2024+ attack paper; the stale flag is expected, not a missing collection.

