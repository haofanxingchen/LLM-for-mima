# 老师四子库覆盖审计（严格口径）

> 生成时间：2026-12-26T20:30:31。本报告按老师任务分解的“字段/可执行性”检查，不是文献完整性证明；`partial` 表示有数据但缺核心字段。

## 0. 结论

- 算法档案：56 个；按本审计口径完整 56、部分 0、缺失 0。
- 文献：436 条（2024+ 190 条），综述/教材/教程 13 条；方法卡 40 张。
- 攻击记录：202 条，已核验 157 条；distinguisher_rounds=125/147，balanced_bits=22/23，access_model=202。
- 代码模板：60 条；分析类可执行覆盖 56 个算法 / 18 类方法（aead-nonce-reuse-forgery, algebraic-cico, algebraic-forgery, boomerang, cube, differential, differential-hull, differential-linear, hash-differential, impossible-differential, integral, key-recovery, linear, linear-hull, message-modification, rotational-xor, sample, zero-correlation-linear）；参考实现/组件校验覆盖 56 个算法。

**判断：四大子库的“条目骨架”已经齐全，当前短板是字段深度、方法可执行化、Hash/密钥恢复自动化，以及综述/教材类文献。**

## 1. 四大子库总览

| 子库 | 老师要求 | 当前证据 | 状态 |
| --- | --- | --- | --- |
| 一：文献与方法论 | 论文/综述/教材；A–K 十一类 | 436 篇；A–K 均有条目；方法卡 40 张 | 可用（I/J 文献待补） |
| 二：算法与组件参数 | 43 算法；轮函数/密钥编排/常数/线性层/测试向量 | 56 档案；完整 56；测试向量 153 组 | 完整 |
| 三：最佳攻击记录 | 区分器/密钥恢复/Hash 三类；Time/Data/Memory/模型/出处 | 202 条；字段覆盖见 §3 | 部分 |
| 四：自动化建模与代码 | MILP/SAT/SMT/CP；Hash 模差分；MITM；可执行 | 60 模板；分析类 56 算法可执行 | 部分 |

## 2. 子库一：文献与方法论 A–K

| 类别 | 论文数 | 2024+ | 方法卡 | 缺口判断 |
| --- | ---: | ---: | ---: | --- |
| A 差分及变体 | 80 | 33 | 6 | 可用 |
| B 线性/零相关 | 28 | 9 | 3 | 可用 |
| C 差分-线性 | 20 | 14 | 3 | 可用 |
| D 回旋镖/矩形 | 22 | 7 | 3 | 可用 |
| E 积分/可分性 | 31 | 10 | 2 | 可用 |
| F 代数/立方/流密码 | 48 | 25 | 4 | 可用 |
| G MitM/不变子空间/相关密钥 | 35 | 12 | 7 | 可用 |
| H Hash 模差分碰撞 | 45 | 21 | 3 | 可用 |
| I 回弹/Super-Sbox | 10 | 5 | 3 | 可用 |
| J 原像/第二原像 | 20 | 9 | 2 | 可用 |
| K 设计理论 | 70 | 25 | 4 | 可用 |

- 综述/教材/教程：**13 条**；已覆盖“论文、综述、教材”三类，下一步补 I/J 近年论文。
- 结论：A–K 每类已有至少 2 张方法卡（当前 40 张）；下一步优先补 I/J 类 2024+ 论文，而不是继续增加方法卡。

## 3. 子库二：算法与组件参数

| 算法 | 家族 | 轮函数 | 密钥编排 | 常数 | 线性层 | 向量≥2 | 组件 | 判定 | 缺失字段 |
| --- | --- | :---: | :---: | :---: | :---: | :---: | ---: | --- | --- |
| ascon | aead | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| chacha20-poly1305 | aead | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| grain-128aead | aead | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| aes | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| aria | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| belt | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| cham | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| clefia | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| craft | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| camellia | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| des | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| deoxys-bc | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| gift | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| hight | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| lblock | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| lea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| led | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| lowmc | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| midori | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| present | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| prince | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| piccolo | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| qarma64 | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| rectangle | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| simon | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| skinny | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sm4 | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| sparx | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| speck | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| serpent | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| tea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| twine | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| warp | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| xtea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| alzette | component | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| blake2s | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| blake3 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| md5 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| photon | hash | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| ripemd128 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha1 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha256 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha3 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha512 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sm3 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| chaskey | mac | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| poly1305 | mac | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| siphash | mac | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| gimli | permutation | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| poseidon2 | permutation | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| xoodoo | permutation | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| chacha20 | stream | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| grain-128 | stream | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| salsa20 | stream | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| trivium | stream | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| zuc | stream | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |

- 未完整算法：**0** 个；43 个档案均已有轮函数/密钥编排/轮常数/线性层/≥2 组测试向量。
- 下一步不是继续加字段，而是逐条与官方标准/已验证实现做二次核对，尤其是 DES/Camellia/CLEFIA/Ascon/SHA-512 的常数与比特序。
- 测试向量：153 组；Xoodoo 已补第二组非零状态向量（平台自测，非 XKCP 官方 KAT）。

## 4. 子库三：最佳攻击记录

| 字段 | 已填 | 总数 | 覆盖率 |
| --- | ---: | ---: | ---: |
| verified | 157 | 202 | 77.7% |
| access_model | 202 | 202 | 100.0% |
| time_log2 | 142 | 202 | 70.3% |
| data_log2 | 119 | 202 | 58.9% |
| memory_log2 | 56 | 202 | 27.7% |
| probability_log2 | 78 | 202 | 38.6% |
| source_slug | 202 | 202 | 100.0% |
| distinguisher_rounds（相关攻击） | 125 | 147 | 85.0% |
| balanced_bits（积分相关） | 22 | 23 | 95.7% |

> `distinguisher_rounds` 与 `balanced_bits` 的分母只统计“确实应该有该字段”的攻击类型；biclique/MITM/collision/preimage/fault 等不强制要求区分器轮数。

**主要缺口：**

- `distinguisher_rounds` 相关记录 125/147；其余仍需逐篇读原文补“区分器轮数”。
- `balanced_bits` 积分相关记录 22/23；剩余 1 条需读论文表格（当前主要是 HIGHT 29 轮）。
- `access_model` 已按攻击家族补默认模型；具体论文若使用不同模型，仍需逐条覆盖。
- Time/Data/Memory 覆盖不均，尤其是 Memory 和 Data。
- 建议先补老师点名算法（AES/PRESENT/GIFT/SKINNY/SIMON/SPECK/SM4）的 2024–2026 记录，每条记录加 `source_quote`/`claim_type`（后续 schema 扩展）以便复核。

## 5. 子库四：自动化建模与代码

| 模板类别 | 数量 |
| --- | ---: |
| cipher-reference | 4 |
| solver | 3 |
| research-agent | 3 |
| integral-division | 3 |
| sbox-analysis | 2 |
| sat-smt | 2 |
| sat | 2 |
| reference-manager | 2 |
| reference-implementation | 2 |
| neural-distinguisher | 2 |
| milp | 2 |
| literature | 2 |
| cp | 2 |
| auto-research-agent | 2 |
| agent-runtime | 2 |
| stream-cipher | 1 |
| smt | 1 |
| sbox-design | 1 |
| sat-smt-milp-cp | 1 |
| permutation-sat | 1 |
| permutation-analysis | 1 |
| milp-cp | 1 |
| meet-in-the-middle | 1 |
| key-recovery | 1 |
| kb-tooling | 1 |
| kb-search | 1 |
| integral-impossible-zero | 1 |
| integral | 1 |
| index | 1 |
| impossible-differential | 1 |
| hash-collision | 1 |
| guess-and-determine | 1 |
| framework | 1 |
| evaluation | 1 |
| differential-linear | 1 |
| cryptanalysis | 1 |
| cp-sat | 1 |
| boomerang | 1 |
| auto-research-benchmark | 1 |
| arx | 1 |

- 参考实现/组件校验覆盖：aes, alzette, aria, ascon, belt, blake2s, blake3, camellia, chacha20, chacha20-poly1305, cham, chaskey, clefia, craft, deoxys-bc, des, gift, gimli, grain-128, grain-128aead, hight, lblock, lea, led, lowmc, md5, midori, photon, piccolo, poly1305, poseidon2, present, prince, qarma64, rectangle, ripemd128, salsa20, serpent, sha1, sha256, sha3, sha512, simon, siphash, skinny, sm3, sm4, sparx, speck, tea, trivium, twine, warp, xoodoo, xtea, zuc。
- 分析类可执行算法：aes, alzette, aria, ascon, belt, blake2s, blake3, camellia, chacha20, chacha20-poly1305, cham, chaskey, clefia, craft, deoxys-bc, des, gift, gimli, grain-128, grain-128aead, hight, lblock, lea, led, lowmc, md5, midori, photon, piccolo, poly1305, poseidon2, present, prince, qarma64, rectangle, ripemd128, salsa20, serpent, sha1, sha256, sha3, sha512, simon, siphash, skinny, sm3, sm4, sparx, speck, tea, trivium, twine, warp, xoodoo, xtea, zuc。
- 分析类已实现方法：aead-nonce-reuse-forgery, algebraic-cico, algebraic-forgery, boomerang, cube, differential, differential-hull, differential-linear, hash-differential, impossible-differential, integral, key-recovery, linear, linear-hull, message-modification, rotational-xor, sample, zero-correlation-linear。
- **关键缺口**：Hash 模差分/消息修改、自动 MitM、自动密钥恢复拼接、BCT/回旋镖、division property/monomial prediction、统一的算法的 DAG/IR 模型。
- `analysis/spn.py` 已把 RECTANGLE/SKINNY/LED/MIDORI 收敛到统一 SPN 描述；但 AES/ARX/Feistel 仍按算法分文件，下一步应借鉴 CLAASP/OCP 的 operator/DAG 抽象，把“算法描述 → 约束模型 → 求解器 → 复核”做成通用流水线。

## 6. 建议补齐顺序

### P0（直接影响毕设“知识库”章节，1–2 周）

1. 给老师点名的 9 个高频算法补全 `spec`：round_function、key_schedule、round_constants、linear_layer/rotation_constants；已有组件表的数据直接结构化。
2. 给 2024–2026 的积分/线性/差分记录补 `distinguisher_rounds`、`balanced_bits`、`access_model`、Time/Data/Memory；每条记录保留原文定位。
3. 补 10–15 条综述/教材/教程，覆盖 A–K 的方法论入口。
4. 把方法卡接入 `symagent context` 与 agent 工具（已完成）；在 Web 搜索中可检索。

### P1（平台能力，2–4 周）

5. 通用统计复核器：差分/线性区分器的 fresh-key 两半验证（已完成 `distinguisher-eval`）。
6. 统一算法 IR：先支持 SPN/Feistel 的 DDT/LAT/比特置换，再扩 ARX 模加。
7. Hash 模差分/消息修改的最小闭环：MD5/SHA-1/SM3 选一个做 demo。
8. 自动密钥恢复拼接：先把 differential distinguisher 接上外围轮，统一复杂度核算。

### P2（研究产出，4–8 周）

9. 回旋镖/BCT、division property/monomial prediction、神经区分器三条线各接一个外部工具。
10. 用 CryptanalysisBench 风格的安全游戏做 blind 评测；把“复现”和“新发现”分开报告。
11. 引入 AlphaEvolve 式“候选区分器程序 → 统计评分 → 保留/变异”循环，但保留独立验证门。

## 7. 已经做得好的部分

- 四大子库都有结构化表，不是散落 PDF；YAML 是唯一事实源。
- 有测试向量、DDT/LAT、独立复核、证据哈希、声明契约，能防止“模型自证”。
- A–K 文献、标准、攻击记录、代码模板的数量已足以支撑论文的“知识库设计”章节。
- 已有安全游戏、agent 会话、MCP、campaign、memory 等 LLM 研究基础设施。

> 结论：下一阶段不要继续堆论文数量，而要把“字段深度 + 可执行性 + 统计复核”做成可展示的闭环。这三项比“再多 100 条未核验记录”更能提升毕设质量。
