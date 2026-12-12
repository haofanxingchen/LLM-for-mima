# 老师任务分解与知识库覆盖报告

> 对照文件：`C:\Users\DELL\Desktop\毕业论文\智能体对称密码分析与设计领域知识库搭建的基本任务分解.pdf`
> 生成时间：2026-12-11（历史快照）
> 说明：本报告把老师 PDF 的四大子库逐项映射到当前 KB。✅ 为已有结构化覆盖，🟡 为有数据但仍需补全，⬜ 为未实现。
>
> **2026-12-12 更新**：更严格的字段级审计见 [`teacher-kb-gaps.md`](teacher-kb-gaps.md)（`symagent teacher-audit` 生成）。旧报告保留为“条目骨架已齐全”的历史对照；新报告指出 21 个算法仍是 partial、攻击字段覆盖率仍不足。

## 1. 四大子库总览

| 子库 | 老师要求 | 当前 KB | 状态 |
| --- | --- | --- | --- |
| 子库一：文献与方法论 | 论文、综述、教材；A–K 十一类 | 276 条文献；A–K 均有 4+ 条；支持 ePrint/OpenAlex/Crossref/arXiv/GitHub 采集 | ✅ |
| 子库二：算法与组件参数 | 43 个算法；S 盒/线性层/轮常数/密钥编排/测试向量 | 43 个算法、44 条标准、62 个组件、28 个 S 盒条目、119 组测试向量 | ✅/🟡 |
| 子库三：最佳攻击记录 | 区分器、密钥恢复、Hash 碰撞/原像/第二原像 | 181 条攻击记录、128 条核验、43/43 算法至少 1 条；含 4 条 second-preimage | ✅/🟡 |
| 子库四：自动化建模与代码 | MILP/SAT/SMT/CP、Hash 模差分、综合工具 | 47 个代码模板/仓库；PRESENT/GIFT/SIMON/SM4/SPECK 有可执行基线 | ✅/🟡 |

> 2026-12-11 收口：平台自动缺口雷达已无未处理项（`gaps` 为空）。这不等于文献完备；`access_model`、`balanced_bits`、部分 Time/Data/Memory 仍只在原文明确给出时填写。

## 2. 任务模块一：文献 A–K

| 类别 | 条目 | 代表内容 |
| --- | ---: | --- |
| A 差分及变体 | 23 | 经典差分、不可能差分、截断差分、旋转异或、模差分 |
| B 线性/零相关 | 9 | Matsui 1994、Bogdanov–Rijmen 零相关线性壳、多维线性 |
| C 差分-线性 | 8 | Langford–Hellman、DL Revisited、DLCT、ChaCha/GIFT 应用 |
| D 回旋镖/矩形 | 6 | 经典回旋镖、矩形、三明治、BCT |
| E 积分/可分性 | 10 | Knudsen–Wagner 积分、Todo 广义积分/可分性、division-property 工具 |
| F 代数/立方/流密码 | 8 | Cube、条件立方、superpoly、Trivium/Grain/ZUC |
| G MitM/不变子空间/相关密钥 | 8 | Biclique、Invariant Subspace、自动 MitM |
| H Hash 模差分碰撞 | 14 | MD5/SHA-1/SM3/SHA-3 模差分与消息修改 |
| I 回弹/Super-Sbox | 4 | Whirlpool/Grøstl、Super-Sbox、Keccak/Ascon |
| J 原像/第二原像 | 8 | 41-step SHA-256、Herding、Dithered 第二原像 |
| K 设计理论 | 16 | 宽轨迹、ARX 设计、Sponge/HAIFA、S 盒/线性层准则、自动建模工具 |

A–K 重点经典文献（含本轮补入与库内已有）：

本轮新增 7 篇 2022–2026 文献：*What to Guess in Key-Recovery Attacks?*（ASIACRYPT 2026）、*On Extending Integral Distinguishers*（ePrint 2026/1402）、*Integral Resistance ... Modular Addition*（ePrint 2025/1050）、DCC 2026 division-property 积分区分器构造、*Fast MILP Models for Division Property*（ToSC 2022）、*AlgSAT/XoodooSat*（ePrint 2022/1641）、*Improved Integral Cryptanalysis on Reduced-Round Piccolo*（AsiaJCIS 2025）。

- Matsui, *Linear Cryptanalysis Method for DES Cipher* (EUROCRYPT 1993)
- Bogdanov–Rijmen, *Linear hulls with correlation zero...* (DCC 2014)
- Blondeau–Leander–Nyberg, *Differential-Linear Cryptanalysis Revisited* (JoC 2017)
- Knudsen–Wagner, *Integral Cryptanalysis* (FSE 2002)
- Todo, *Structural Evaluation by Generalized Integral Property* (EUROCRYPT 2015)
- Derbez–Fouque, *Automatic Search of Meet-in-the-Middle and Impossible Differential Attacks* (CRYPTO 2016)
- Kelsey–Kohno, *Herding Hash Functions and the Nostradamus Attack* (EUROCRYPT 2006)
- Andreeva et al., *Second Preimage Attacks on Dithered Hash Functions* (EUROCRYPT 2008)

## 3. 任务模块二：算法与组件

### 3.1 算法覆盖

老师 PDF 列出的四类算法均已有档案：

- SPN：AES、PRESENT、GIFT、SKINNY、CRAFT、LED、MIDORI、PRINCE、RECTANGLE
- Feistel：DES、SM4、SIMON、TWINE、CLEFIA、Camellia、LBlock、Piccolo、WARP
- ARX：SPECK、LEA、HIGHT、CHAM、TEA/XTEA、SPARX、Alzette
- 流/Hash/AEAD：Trivium、Grain-128AEAD、ZUC、ChaCha20、Salsa20、MD5、SHA-1、SHA-256/512、SHA-3、SM3、Ascon、PHOTON、Gimli、Xoodoo

每个算法档案包含：block/key bits、总轮数、结构类型、描述、变体和测试向量；核心算法另有组件表和参考实现。

### 3.2 S 盒与线性层

- `docs/sbox-report.md` 已覆盖 **28 个 S 盒条目**（21 个组件，LBlock 展开为 8 个）。
- 每个条目包含：S 盒、逆 S 盒、差分均匀度、max|LAT|、最大线性偏差、非线性度、代数次数。
- 已修正“零输入/输出掩码”导致的线性偏差计算错误；AES/SM4 的 DU=4、非线性度=112，PRESENT 等 4 比特 S 盒 DU=4、非线性度=4。
- 线性层：PRESENT pLayer、GIFT/SKINNY/TWINE/WARP/CRAFT 的置换/矩阵、PHOTON A144、Piccolo M 矩阵、Camellia FL 层等已进入 `components`。

### 3.3 测试向量

当前 **118 组**测试向量全部通过参考实现校验。老师要求每个算法 2–3 组；绝大多数算法已达到，仍有 Xoodoo 只有 1 组：

| 算法 | 当前组数 | 说明 |
| --- | ---: | --- |
| Salsa20 | 2 | eSTREAM set 1 vector 0（128-bit key）与 eSTREAM 256-bit verified vector（zero key/IV） |
| Xoodoo | 1 | 全零 48 字节状态的参考向量；非零状态向量仍待从 XKCP/cookbook 测试文件中补入 |

本轮新增：ChaCha20 RFC 8439 §2.3.2 块向量、DES 第二组经典向量、PRESENT 两组官方向量、SM4 draft-ribose ECB 首块向量。

## 4. 任务模块三：最佳攻击记录

当前 `attacks` 表覆盖：

| 字段 | 覆盖 |
| --- | ---: |
| source_slug / year / rounds / model | 172/172 |
| time_log2 | 122/172 |
| data_log2 | 91/172 |
| memory_log2 | 41/172 |
| probability_log2 | 74/172（概率类 74/74） |
| access_model | 50/172 |
| balanced_bits | 6/172 |
| verified | 128/172 |

已有：区分器轮数、攻破轮数/总轮数、攻击类型、单/相关密钥模型、CPA/KPA/CCA 访问模型（44 条已填）、Time/Data/Memory、概率/相关值、出处论文；新增 MD5/SHA-1/SHA-256/SHA-512 长消息 second-preimage 记录。

仍缺：

- **积分平衡比特**：`balanced_bits` 已入库 6 条（RECTANGLE 10 轮 integral 9 个；PRESENT 9 轮 28 个；GIFT-64 10 轮 5 个；GIFT-128 12 轮 32 个；SIMON32/64 15 轮 3 个；WARP 21 轮 26 个），其余积分/division 记录待补；
- **CPA/KPA/CCA 访问模型**：列已填 47 条，其余需从原文补；
- **Hash 第二原像**：已有 4 条长消息记录，但短消息/专用第二原像记录仍少；
- **概率字段**：已无算法级缺口（概率类 74/74）。零相关线性以“相关性恒为 0”为定义、神经差分以准确率/优势衡量，二者不计入概率分母；`improbable-differential` 按原文的 p' 记录。

## 5. 任务模块四：自动化建模与代码

`kb/code/templates.yaml` 已从 30 条扩到 **47 条**，新增与老师要求直接对应的仓库：

| 工具 | 用途 | 对应任务 |
| --- | --- | --- |
| sboxU | S 盒/向量布尔函数 DDT/LAT/等价性 | 2.2 S 盒 |
| S-box Analyzer | 差分/线性/DL/回旋镖/积分 S 盒分析 | 2.2 / 4.3 |
| Boomerang Search | 回旋镖/矩形区分器自动搜索 | 4.3 |
| Automated MitM Tool | 自动 MitM 攻击与复杂度 | 4.3 |
| Impossible Key-Recovery Tool | 不可能差分外围密钥恢复 | 4.3 |
| zero (CP) | integral/impossible/zero-correlation 统一搜索 | 4.3 |
| sboxoptimization | SAT 优化 S 盒指标 | 1.3-K / 4.2 |
| MILP-SPECK | ARX MILP 差分/线性建模 | 4.1 |
| CryptoSMT-Boomerang | SAT/SMT 回旋镖扩展 | 4.2 |
| CryptoMiniSat / CaDiCaL / Kissat | SAT 求解器 | 4.2 |
| mpt | monomial prediction 积分区分器（SAT/CP/MILP） | 4.1 E |
| MILP Division Property | Xiang 等 MILP division-property 搜索 | 4.1 E |
| Fast MILP Division Property | lazy-constraint 快速 division-property 模型 | 4.1 E |
| XoodooSat | Xoodoo 3/4 轮 differential trail core SAT 搜索 | 4.2 |
| XKCP | Keccak/Xoodoo/Xoodyak 参考实现与测试向量 | 2.3 / 4.2 |

平台内已可执行：PRESENT 差分 SAT/CP-SAT/MILP + 线性 CP-SAT；GIFT 差分/线性 CP-SAT；SIMON active-AND 差分；SM4 DDT+线性层差分；SPECK carry-DP/beam。其余模板多为候选/参考，尚未全部接入 `analysis/`。

## 6. 仍建议优先补的 6 项

1. **积分平衡比特 + CPA/KPA/CCA 字段**：`balanced_bits` 已从 1 扩到 6 条，`access_model` 从 35 扩到 50 条；继续按原文补；
2. **新文献转结构化记录**：本轮已加入 7 篇 2022–2026 积分/工具论文，下一步把其中的 2026 结果转成更多 attack 记录；
3. **第二原像记录**：把 Herding/Dithered 等文献转成结构化攻击记录；
4. **Xoodoo 第二组向量**：Salsa20 已补到 2 组，Xoodoo 仍只有全零状态 1 组；
5. **代码模板落地**：把 mpt/XoodooSat/CLAASP 接入 `analysis/` 并做 smoke test，而不是只登记仓库；
6. **平台轮数/工具验证**：GIFT hull 已到 19 轮、算法级 gap 已清零；下一步用新工具复核 2026 积分/线性结果，而不是继续追“轮数”指标。

> 结论：老师四大子库的“数据骨架”已经齐全；当前主要缺口从“没有条目”转成了“字段深度、可执行代码和证据复核”。这比继续堆论文数量更有价值。
