# 自主探索候选：跨方向迁移

- since: `2025-01-01`
- live check: `True`
- 目标：提出“可以尝试什么”，不是自动宣称新颖。

> 这些是 KB + 近期文献支持的候选假设。正式开题前仍需读全文；`novelty_risk` 只是启发式。

| 分数 | 假设 | 类型 | KB 空白 | 近期命中 | 新鲜度风险 | Pilot |
| ---: | --- | --- | --- | ---: | --- | --- |
| 10.0 | Rebound attack from hash compression → PRESENT | rebound | yes | 0 | low | `present/differential` |
| 10.0 | Rebound attack from hash compression → SM4 | rebound | yes | 0 | low | - |
| 10.0 | Meet-in-the-middle preimage → SPECK | mitm | yes | 0 | low | `speck/differential` |
| 10.0 | Rotational cryptanalysis from hash → SPECK | rotational | yes | 0 | low | `speck/differential` |
| 10.0 | Algebraic/SAT collision → SM4 | sat | yes | 0 | low | - |
| 9.5 | Algebraic/SAT collision → SPECK | sat | yes | 1 | low | `speck/differential` |
| 9.0 | Hash linear/correlation trail → SPECK | linear | yes | 0 | high | `speck/differential` |
| 9.0 | Meet-in-the-middle preimage → SIMON | mitm | yes | 0 | medium | - |
| 9.0 | Algebraic/SAT collision → SIMON | sat | yes | 0 | medium | - |
| 9.0 | Algebraic/SAT collision → PRESENT | sat | yes | 2 | low | `present/differential` |
| 9.0 | Integral/division property to hash → MD5 | integral | yes | 0 | low | - |
| 8.0 | Boomerang from block cipher to hash → MD5 | boomerang | yes | 0 | medium | - |

## Rebound attack from hash compression → PRESENT

把 rebound 的 inbound/outbound 拆分用于 AES-like SPN 的差分区分器。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher present --method differential --engine cpsat --max-rounds 5`
  - proxy：只验证 PRESENT 上的差分搜索能力，不验证该迁移假设本身。
- pilot 结果：`present-differential-20261209t063801` status=completed best_round=5 value=-20.0 report=D:\毕设相关\symagent\data\reports\present-differential-20261209t063801.md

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

## Rotational cryptanalysis from hash → SPECK

把 ARX hash 的旋转/旋转-XOR 分析迁移到 SPECK/SIMON/SipHash 类结构。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Algebraic/SAT collision → SM4

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Algebraic/SAT collision → SPECK

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：1
  - 2026 Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Hash linear/correlation trail → SPECK

把 hash 的线性逼近/相关度传播思路迁移到分组密码线性特征与线性壳。

- 目标结构：ARX
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 在线 OpenAlex 风险检查：high（5 条）
  - 2026 A Reinforcement Learning Approach to Linear Cryptanalysis for SPECK 32 (https://openalex.org/W7214822525)
  - 2026 Modeling and application of AND gates’s correlation in linear cryptanalysis (https://doi.org/10.1186/s42400-026-00586-3)
  - 2026 Improved Differential-Linear Analysis for the Speck Family (https://doi.org/10.1109/jiot.2026.3681805)
- 可跑 proxy pilot：`symagent research --cipher speck --method differential --engine arx-dp-beam --max-rounds 5`
  - proxy：只验证 SPECK 上的 ARX 差分搜索能力，不验证该迁移假设本身。

## Meet-in-the-middle preimage → SIMON

把 hash 原像的 MITM 分层思想迁移到 Feistel/ARX 的密钥恢复或中间状态匹配。

- 目标结构：Feistel
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 在线 OpenAlex 风险检查：medium（2 条）
  - 2025 Improved Differential Meet-in-the-Middle Cryptanalysis on SIMON and Piccolo (https://doi.org/10.1007/978-981-96-9095-4_5)
  - 2025 Improved Cryptanalysis of GIFT-64 (https://doi.org/10.46586/tosc.v2025.i4.284-307)

## Algebraic/SAT collision → SIMON

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：Feistel
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 在线 OpenAlex 风险检查：medium（2 条）
  - 2026 Differential-linear cryptanalysis on SIMON with dynamic key-guessing techniques from an algebraic perspective (https://doi.org/10.23919/jcc.fa.2024-0226.202610)
  - 2026 Automated differential–linear cryptanalysis of SIMON-like ciphers via truncated differential (https://doi.org/10.1007/s10623-026-01931-w)

## Algebraic/SAT collision → PRESENT

把 hash 的代数/SAT 碰撞建模迁移到分组密码的密钥恢复或差分路径约束。

- 目标结构：SPN
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：2
  - 2026 touikss/present-sat-cryptanalysis
  - 2026 Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers
- 可跑 proxy pilot：`symagent research --cipher present --method differential --engine cpsat --max-rounds 5`
  - proxy：只验证 PRESENT 上的差分搜索能力，不验证该迁移假设本身。

## Integral/division property to hash → MD5

把积分/可分性区分器迁移到 sponge/Merkle-Damgård hash。

- 目标结构：hash
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0

## Boomerang from block cipher to hash → MD5

把分组密码的回旋镖/矩形区分器迁移到 hash 压缩函数。

- 目标结构：hash
- KB 中该攻击类型：未记录
- 近期文献命中（本地 KB）：0
- 在线 OpenAlex 风险检查：medium（1 条）
  - 2025 New automated approaches in cryptanalysis (https://doi.org/10.70675/2b8d71d1z5bcdz4c4dzbd02z924896117c9f)

