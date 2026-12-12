# 老师四子库覆盖审计（严格口径）

> 生成时间：2026-12-12T15:28:56。本报告按老师任务分解的“字段/可执行性”检查，不是文献完整性证明；`partial` 表示有数据但缺核心字段。

## 0. 结论

- 算法档案：43 个；按本审计口径完整 22、部分 21、缺失 0。
- 文献：301 条（2024+ 130 条），综述/教材/教程仅 8 条；方法卡 19 张。
- 攻击记录：181 条，已核验 136 条；distinguisher_rounds=41，balanced_bits=9，access_model=59。
- 代码模板：56 条；分析类可执行覆盖 5 个算法 / 5 类方法（differential, differential-hull, linear, linear-hull, sample）；参考实现/组件校验覆盖 43 个算法。

**判断：四大子库的“条目骨架”已经齐全，当前短板是字段深度、方法可执行化、Hash/密钥恢复自动化，以及综述/教材类文献。**

## 1. 四大子库总览

| 子库 | 老师要求 | 当前证据 | 状态 |
| --- | --- | --- | --- |
| 一：文献与方法论 | 论文/综述/教材；A–K 十一类 | 301 篇；A–K 均有条目；方法卡 19 张 | 部分 |
| 二：算法与组件参数 | 43 算法；轮函数/密钥编排/常数/线性层/测试向量 | 43 档案；完整 22；测试向量 119 组 | 部分 |
| 三：最佳攻击记录 | 区分器/密钥恢复/Hash 三类；Time/Data/Memory/模型/出处 | 181 条；字段覆盖见 §3 | 部分 |
| 四：自动化建模与代码 | MILP/SAT/SMT/CP；Hash 模差分；MITM；可执行 | 56 模板；分析类 5 算法可执行 | 部分 |

## 2. 子库一：文献与方法论 A–K

| 类别 | 论文数 | 2024+ | 方法卡 | 缺口判断 |
| --- | ---: | ---: | ---: | --- |
| A 差分及变体 | 25 | 11 | 5 | 可用 |
| B 线性/零相关 | 12 | 3 | 2 | 可用 |
| C 差分-线性 | 8 | 5 | 1 | 方法卡偏少（<2） |
| D 回旋镖/矩形 | 6 | 2 | 1 | 方法卡偏少（<2） |
| E 积分/可分性 | 17 | 6 | 2 | 可用 |
| F 代数/立方/流密码 | 9 | 5 | 1 | 方法卡偏少（<2） |
| G MitM/不变子空间/相关密钥 | 8 | 3 | 3 | 可用 |
| H Hash 模差分碰撞 | 15 | 10 | 1 | 方法卡偏少（<2） |
| I 回弹/Super-Sbox | 4 | 1 | 1 | 方法卡偏少（<2） |
| J 原像/第二原像 | 8 | 1 | 1 | 方法卡偏少（<2） |
| K 设计理论 | 20 | 7 | 1 | 方法卡偏少（<2） |

- 综述/教材/教程：**8 条**，明显少于老师要求的“论文、综述、教材”三类。
- 建议：每个类别至少 1 张方法卡（当前 19 张），A–K 每类至少 2 篇 2024+ 文献；教材类补 Knudsen–Robshaw、Carlet、Katz–Lindell 等。

## 3. 子库二：算法与组件参数

| 算法 | 家族 | 轮函数 | 密钥编排 | 常数 | 线性层 | 向量≥2 | 组件 | 判定 | 缺失字段 |
| --- | --- | :---: | :---: | :---: | :---: | :---: | ---: | --- | --- |
| ascon | aead | 是 | - | 是 | 是 | 是 | 2 | partial | key_schedule |
| grain-128aead | aead | - | 是 | - | - | 是 | 1 | partial | round_function, round_constants, linear_layer |
| aes | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| belt | block | 是 | 是 | - | - | - | 1 | partial | round_constants, linear_layer, test_vectors_2 |
| cham | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| clefia | block | 是 | - | - | - | 是 | 2 | partial | key_schedule, round_constants, linear_layer |
| craft | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| camellia | block | 是 | - | - | 是 | 是 | 2 | partial | key_schedule, round_constants |
| des | block | - | - | - | - | 是 | 1 | partial | round_function, key_schedule, round_constants, linear_layer |
| gift | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| hight | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| lblock | block | 是 | 是 | - | 是 | 是 | 2 | partial | round_constants |
| lea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| led | block | 是 | - | - | - | 是 | 1 | partial | key_schedule, round_constants, linear_layer |
| midori | block | 是 | - | - | - | 是 | 1 | partial | key_schedule, round_constants, linear_layer |
| present | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| prince | block | 是 | - | - | - | 是 | 1 | partial | key_schedule, round_constants, linear_layer |
| piccolo | block | 是 | - | - | 是 | 是 | 2 | partial | key_schedule, round_constants |
| rectangle | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| simon | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| skinny | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sm4 | block | 是 | 是 | 是 | 是 | 是 | 2 | complete | - |
| sparx | block | 是 | - | - | 是 | 是 | 1 | partial | key_schedule, round_constants |
| speck | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| tea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| twine | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| warp | block | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |
| xtea | block | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| alzette | component | - | - | - | - | 是 | 1 | partial | round_function, key_schedule, round_constants, linear_layer |
| md5 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| photon | hash | - | - | 是 | 是 | 是 | 3 | partial | round_function, key_schedule |
| sha1 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha256 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha3 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| sha512 | hash | - | - | 是 | 是 | 是 | 1 | partial | round_function, key_schedule |
| sm3 | hash | 是 | 是 | 是 | 是 | 是 | 1 | complete | - |
| gimli | permutation | - | 是 | - | 是 | 是 | 1 | partial | round_function, round_constants |
| xoodoo | permutation | - | 是 | - | 是 | - | 1 | partial | round_function, round_constants, test_vectors_2 |
| chacha20 | stream | 是 | - | - | - | 是 | 1 | partial | key_schedule, round_constants, linear_layer |
| grain-128 | stream | 是 | 是 | - | 是 | 是 | 1 | partial | round_constants |
| salsa20 | stream | 是 | - | - | - | 是 | 1 | partial | key_schedule, round_constants, linear_layer |
| trivium | stream | 是 | 是 | - | 是 | 是 | 1 | partial | round_constants |
| zuc | stream | 是 | 是 | 是 | 是 | 是 | 3 | complete | - |

- 未完整算法：**21** 个。优先补老师点名的 SPN/Feistel/ARX 代表算法，而不是平均用力。
- 很多档案的 `spec` 只有 `note`，但组件表里已有 S 盒/置换；这类应把公式、轮常数、密钥编排、移位表从实现/标准中抽取到结构化字段。
- 测试向量：Xoodoo 仍只有 1 组；其余算法已满足 2–3 组。

## 4. 子库三：最佳攻击记录

| 字段 | 已填 | 总数 | 覆盖率 |
| --- | ---: | ---: | ---: |
| verified | 136 | 181 | 75.1% |
| distinguisher_rounds | 41 | 181 | 22.7% |
| balanced_bits | 9 | 181 | 5.0% |
| access_model | 59 | 181 | 32.6% |
| time_log2 | 127 | 181 | 70.2% |
| data_log2 | 98 | 181 | 54.1% |
| memory_log2 | 42 | 181 | 23.2% |
| probability_log2 | 75 | 181 | 41.4% |
| source_slug | 181 | 181 | 100.0% |

**主要缺口：**

- `distinguisher_rounds` 覆盖不足：大量记录只有 `rounds_broken`，无法区分“区分器轮数”与“攻破轮数”。
- `balanced_bits` 仅覆盖少数积分记录，老师明确要求的“积分平衡比特数量”仍是大面积空白。
- `access_model` 仍不足一半；CPA/KPA/CCA 是老师要求字段。
- Time/Data/Memory 覆盖不均，尤其是 Memory 和 Data。
- 建议先补老师点名算法（AES/PRESENT/GIFT/SKINNY/SIMON/SPECK/SM4）的 2024–2026 记录，每条记录加 `source_quote`/`claim_type`（后续 schema 扩展）以便复核。

## 5. 子库四：自动化建模与代码

| 模板类别 | 数量 |
| --- | ---: |
| solver | 3 |
| research-agent | 3 |
| integral-division | 3 |
| sbox-analysis | 2 |
| sat-smt | 2 |
| reference-manager | 2 |
| reference-implementation | 2 |
| neural-distinguisher | 2 |
| milp | 2 |
| literature | 2 |
| cipher-reference | 2 |
| auto-research-agent | 2 |
| agent-runtime | 2 |
| stream-cipher | 1 |
| smt | 1 |
| sbox-design | 1 |
| sat-smt-milp-cp | 1 |
| sat | 1 |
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
| cp | 1 |
| boomerang | 1 |
| auto-research-benchmark | 1 |
| arx | 1 |

- 参考实现/组件校验覆盖：aes, alzette, ascon, belt, camellia, chacha20, cham, clefia, craft, des, gift, gimli, grain-128, grain-128aead, hight, lblock, lea, led, md5, midori, photon, piccolo, present, prince, rectangle, salsa20, sha1, sha256, sha3, sha512, simon, skinny, sm3, sm4, sparx, speck, tea, trivium, twine, warp, xoodoo, xtea, zuc。
- 分析类可执行算法：gift, present, simon, sm4, speck。
- 分析类已实现方法：differential, differential-hull, linear, linear-hull, sample。
- **关键缺口**：Hash 模差分/消息修改、自动 MitM、自动密钥恢复拼接、BCT/回旋镖、division property/monomial prediction、统一的算法的 DAG/IR 模型。
- 现有 `analysis/` 按算法分文件，扩展成本高；应借鉴 CLAASP/OCP 的 operator/DAG 抽象，把“算法描述 → 约束模型 → 求解器 → 复核”做成通用流水线。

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
