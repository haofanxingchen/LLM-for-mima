# 自主探索候选：跨方向迁移

- since: `2025-01-01`
- live check: `False`
- 目标：提出“可以尝试什么”，不是自动宣称新颖。

> 这些是 KB + 近期文献支持的候选假设。正式开题前仍需读全文；`novelty_risk` 只是启发式。

| 分数 | 假设 | 类型 | KB 空白 | 近期命中 | 新鲜度风险 | Pilot |
| ---: | --- | --- | --- | ---: | --- | --- |
| 9.0 | Hash linear/correlation trail → SPECK | linear | yes | 0 | n/a | `speck/differential` |
| 9.0 | Linear trail clustering → GIFT-64 | linear | no | 0 | n/a | `gift/-` |
| 9.0 | Rebound attack from hash compression → PRESENT | rebound | yes | 0 | n/a | `present/differential` |
| 9.0 | Rebound attack from hash compression → GIFT-64 | rebound | yes | 0 | n/a | `gift/differential` |
| 9.0 | Rebound attack from hash compression → SM4 | rebound | yes | 0 | n/a | - |
| 9.0 | Meet-in-the-middle preimage → SPECK | mitm | yes | 0 | n/a | `speck/differential` |
| 9.0 | Meet-in-the-middle preimage → SIMON | mitm | yes | 0 | n/a | - |
| 9.0 | Rotational cryptanalysis from hash → SPECK | rotational | yes | 0 | n/a | `speck/differential` |
| 9.0 | Algebraic/SAT collision → SIMON | sat | yes | 0 | n/a | - |
| 9.0 | Algebraic/SAT collision → SM4 | sat | yes | 0 | n/a | - |
| 8.5 | Algebraic/SAT collision → GIFT-64 | sat | yes | 1 | n/a | `gift/differential` |
| 8.5 | Algebraic/SAT collision → SPECK | sat | yes | 1 | n/a | `speck/differential` |
| 8.0 | Linear trail clustering → SPECK | linear | yes | 0 | n/a | `speck/differential` |
| 8.0 | Differential-linear combination → SIMON | differential-linear | yes | 0 | n/a | - |
| 8.0 | Boomerang from block cipher to hash → MD5 | boomerang | yes | 0 | n/a | - |
| 8.0 | Integral/division property to hash → MD5 | integral | yes | 0 | n/a | - |
| 7.5 | Differential trail clustering → GIFT-64 | differential | no | 3 | n/a | `gift/hull` |
| 7.5 | Differential-linear combination → SPECK | differential-linear | yes | 1 | n/a | `speck/differential` |
| 7.0 | Differential-linear combination → SM4 | differential-linear | yes | 2 | n/a | - |
| 7.0 | Algebraic/SAT collision → PRESENT | sat | yes | 4 | n/a | `present/differential` |

## Hash linear/correlation trail → SPECK

把 hash 的线性逼近/相关度传播思路迁移到分组密码线性特征与线性壳。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Linear trail clustering → GIFT-64

把单条最优线性特征扩展为多条 trail 的相关性聚类，比较单特征与 hull。

- 目标结构：SPN
- KB 中该攻击类型：已有记录
- 近期文献命中（本地 KB）：0
- 可跑 pilot：`symagent hull --cipher gift --method linear --rounds 4 --max-trails 3`
  - 直接跑 GIFT 线性 trail 聚类下界。

## Rebound attack from hash compression → PRESENT

把 rebound 的 inbound/outbound 拆分用于 AES-like SPN 的差分区分器。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher present --method differential --engine cpsat --max-rounds 5`
  - proxy：只验证 PRESENT 上的差分搜索能力，不验证该迁移假设本身。

## Rebound attack from hash compression → GIFT-64

把 rebound 的 inbound/outbound 拆分用于 AES-like SPN 的差分区分器。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher gift --method differential --engine cpsat --max-rounds 4`
  - proxy：只验证 GIFT 差分搜索能力，不验证该迁移假设本身。

## Rebound attack from hash compression → SM4

把 rebound 的 inbound/outbound 拆分用于 AES-like SPN 的差分区分器。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Meet-in-the-middle preimage → SPECK

把 hash 原像的 MITM 分层思想迁移到 Feistel/ARX 的密钥恢复或中间状态匹配。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Meet-in-the-middle preimage → SIMON

把 hash 原像的 MITM 分层思想迁移到 Feistel/ARX 的密钥恢复或中间状态匹配。

- 目标结构：Feistel
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Rotational cryptanalysis from hash → SPECK

把 ARX hash 的旋转/旋转-XOR 分析迁移到 SPECK/SIMON/SipHash 类结构。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Algebraic/SAT collision → SIMON

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：Feistel
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Algebraic/SAT collision → SM4

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Algebraic/SAT collision → GIFT-64

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：1
  - 2026 emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher
- 可跑 proxy pilot：`symagent research --cipher gift --method differential --engine cpsat --max-rounds 4`
  - proxy：只验证 GIFT 差分搜索能力，不验证该迁移假设本身。

## Algebraic/SAT collision → SPECK

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：1
  - 2026 Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Linear trail clustering → SPECK

把单条最优线性特征扩展为多条 trail 的相关性聚类，比较单特征与 hull。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Differential-linear combination → SIMON

把差分区分器与线性区分器组合，探索 differential-linear 区分器。

- 目标结构：Feistel
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Boomerang from block cipher to hash → MD5

把分组密码的回旋镖/矩形区分器迁移到 hash 压缩函数。

- 目标结构：hash
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Integral/division property to hash → MD5

把积分/可分性区分器迁移到 sponge/Merkle-Damgård hash。

- 目标结构：hash
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Differential trail clustering → GIFT-64

把单条最优差分特征扩展为多条 trail 的聚类/hull 估计，观察 best-trail 与 hull 的差距。

- 目标结构：SPN
- KB 中该攻击类型：已有记录
- 近期文献命中（本地 KB）：3
  - 2026 A Deeper Look at Related-Key Differentials of GIFT-64: From Trails to Differentials
  - 2026 emt173/Integrated-Differential-Cryptanalysis-of-the-GIFT-Block-Cipher
  - 2026 HoucemeddineHermassi/ISA-NDC-An-Explainable-Deep-Learning-Framework-for-Automated-Cryptanalysis-of-SPN-Ciphers
- 可跑 pilot：`symagent hull --cipher gift --method differential --rounds 4 --max-trails 3`
  - 直接跑 GIFT 差分 trail 聚类下界。

## Differential-linear combination → SPECK

把差分区分器与线性区分器组合，探索 differential-linear 区分器。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：1
  - 2026 Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Differential-linear combination → SM4

把差分区分器与线性区分器组合，探索 differential-linear 区分器。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：2
  - 2026 On Optimal Long-Round Linear Approximations and Improved Multiple Linear Attacks on SM4
  - 2025 Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks

## Algebraic/SAT collision → PRESENT

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：4
  - 2026 touikss/present-sat-cryptanalysis
  - 2026 Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers
  - 2025 Analysis of the cryptographic strength of the SHA-256 hash function using the SAT approach
- 可跑 proxy pilot：`symagent research --cipher present --method differential --engine cpsat --max-rounds 5`
  - proxy：只验证 PRESENT 上的差分搜索能力，不验证该迁移假设本身。

