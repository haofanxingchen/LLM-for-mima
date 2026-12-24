# AES-128 跨密码方法迁移与杂糅算法实验（10 轮黑盒负结果，2026-12-17）

> 要求：继续尝试不同方法，不局限于已有 AES 结果；把其他密码的破解方法迁移到 AES 上，或自行构思杂糅算法，看能否完成 10 轮破解。
>
> **结论**：本轮新增并实际运行了 5 类跨密码方法迁移探针和 6 种杂糅算法设想。它们都只复现了各自已知的有限轮数性质或在 10 轮处失败，**没有发现、没有实现、也没有恢复任何实用黑盒 10 轮 AES-128 密钥**。标准单密钥黑盒 10 轮 AES-128 仍未被实用破解。

## 1. 平台记录

- 新增模块：`src/symagent/analysis/aes_method_transfer.py`
- CLI：`symagent aes-attack --mode transfer --rounds 10 --seed 42 --record --json`
- Agent 工具：`aes_attack(mode="transfer", ...)`
- 流水线：`run_experiment(cipher="aes", method="method-transfer", max_rounds=10)`
- 第 13 类契约：`method-transfer`（强制负结果边界；拦截把 3 轮积分、4 轮 yoyo、2 轮 subspace trail 或 SAT 超时外推为 10 轮破解）
- 能力矩阵：AES `method-transfer`（engine `transfer-lab`，verifier `aes_method_transfer.verify_transfer_lab`）

实际库记录（seed=42）：

| 项目 | 值 |
| --- | --- |
| 第一阶段实验 | **#130** / 重放 **#131**（初版 5 类探针；已完成并入档） |
| 第二阶段增强实验 | **#132** `aes-method-transfer-20261217t120351`（completed，verified，`status=no_practical_blackbox_break`；新增 structured/large cube、wide-trail 差分/线性界、SAT 部分密钥缩放） |
| 第二阶段重放实验 | **#133** `aes-method-transfer-20261217t120429` |
| 复现检查 | `reproduction_check` 通过 |
| 契约检查 | `contract-check 132 --record` **pass**（0 error / 0 warning，证据 #121） |
| 运行用时 | 约 33 秒（含 cube 20-bit、LAT 扫描和多个 8 秒 SAT 超时） |
| 研究记忆 | `memory-sync` 后 133 条 active memory |

复现：

```powershell
symagent aes-attack --mode transfer --rounds 10 --seed 42 --record --json
symagent experiment-reproduce 132
symagent contract-check 132 --record
```

## 2. 迁移的方法与本地结果

### 2.1 Cube attack / 高阶差分（流密码方向）

- 来源思路：Dinur–Shamir cube attack；把公开明文/IV 位当作 cube，对 2^d 个输入求输出异或，寻找低次/零 superpoly。
- 平台探针：
  - **3 轮 Square 对照**：取一个活跃输入字节的 8 个 bit 作为 cube，`final_mixcolumns=True`；输出异或为全零，`zero_output_bytes=16/16`，复现经典积分性质。
  - **第二阶段增强（实验 #132）**：10 轮共测试 **13 个 cube**：4 个随机 8-bit、1 个随机 12-bit、4 个随机 16-bit、1 个随机 20-bit，以及 3 个结构化 16-bit cube（同一列字节对 (0,1)、对角字节对 (0,5)、同一行字节对 (0,4)）；使用 PyCryptodome 全轮 AES + Gray-code 枚举。13 个 cube 全部 `zero_output_bytes=0/16`（`full_10_all_zero_cube_found=false`）。
- 结论：3 轮积分对照成立，但 10 轮随机/结构化/大尺寸 cube 均呈现随机分布，没有找到全零 superpoly；**不构成 10 轮区分器或密钥恢复**。

### 2.2 Yoyo game（Skipjack / Feistel / 通用 SPN 方向）

- 来源思路：Rønjom–Bardeh–Helleseth, *Yoyo Tricks with AES*, ASIACRYPT 2017（ePrint 2017/980）；yoyo 通过交换两个密文的 32-bit 列并在加解密之间往返，保持明文/密文差分的零模式。
- 平台探针（对 final MixColumns 的 AES 变体）：
  - 4 轮：12/12 次试验的零列模式与原始明文差分一致（`all_match=true`），验证 4 轮精确 yoyo 性质。
  - 5 轮：仅 1/12 次偶然一致（`all_match=false`）。
  - 10 轮：仅 1/12 次偶然一致（`all_match=false`）。
- 结论：yoyo 迁移在 AES 上确实有效，但只到 4 轮精确性质；**5 轮和 10 轮均失败**。这与 yoyo 文献中 5 轮需额外 key guessing/2^11+ 数据、6 轮仅不可行区分器的边界一致。

### 2.3 Subspace trail / invariant subspace（AES-like / PRINCE 类方向）

- 来源思路：Grassi–Rechberger–Rønjom, *Subspace Trail Cryptanalysis and its Applications to AES*（ePrint 2016/592）。
- 平台验证（列优先状态索引）：
  - `C0 = {0,1,2,3}`（第 0 列），`D0 = {0,5,10,15}`（ShiftRows 映到第 0 列的对角线），`ID0 = {0,7,10,13}`，`M0 = MC(ID0)` 是 32-bit 线性子空间。
  - **D0 → C0**（1 轮）：64 次随机陪集采样全部落在 C0 仿射子空间内（true）。
  - **C0 → M0**（1 轮）：64 次采样全部落在 M0 内（true）。
  - **D0 → M0**（2 轮）：64 次采样全部落在 M0 内（true）。
  - **第 3 轮**：从 M0 陪集出发的 64 个差分向量生成秩为 **64**（> 32），不再被任何 32 维子空间包含（`extends_beyond_2_rounds=false`）。
- 结论：AES 的精确 subspace trail 只延长到 2 轮；再加一轮即塌缩。后续轮数只能靠外层 key guessing 形成有限轮区分器，**不能直接到 10 轮，也不是密钥恢复**。

### 2.4 Value-MITM / 字节依赖分析（hash preimage MITM 方向）

- 来源思路：MITM 预像/分组密码攻击，把主密钥字节分给前向和后向两个独立计算侧，在中间状态匹配。
- 平台计算（AES-128 密钥编排 + 标准加密的字节级依赖，已知明文/密文）：
  - 轮密钥单字节依赖主密钥字节数（轮 0..10 首字节）：`[1, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5]`。
  - 状态字节最小依赖主密钥字节数（轮 1..10）：`[6, 16, 16, 16, 16, 16, 16, 16, 16, 16]`。
  - **第 2 轮后每个状态字节都依赖全部 16 个主密钥字节**（`diffusion_round_all16=2`）。
  - 对每个中间边界 r=1..9，检查前向可计算字节集合与后向可计算字节集合是否存在**互不相交的主密钥字节子集**：所有边界均为 **0 个 disjoint pair**（`disjoint_value_mitm_boundary_found=false`）。
- 结论：在这种 value-computation 的字节依赖模型下，AES-128 没有可把 128-bit 密钥分成两个独立子集的标准 MITM 分裂；这也是为什么达到 7–10 轮的是依赖差分/多集的 DS-MITM/biclique，而不是简单的 value-MITM。**不是 10 轮攻击**。

### 2.5 限时 SAT / 代数方程尝试（代数密码分析方向）

- 平台实现：把 AES-128 的 S-box 直接编码为 256×8 个表约束，XOR/MixColumns 编码成 CNF；对一个已知明文-密文对、未知 128-bit 主密钥，用 `Cadical195` 在独立子进程中限时求解。
- 实测：
  - **1 轮**：800 个变量、42,752 个子句；编码 0.017s，求解 **3.763s → sat**（验证编码可用）。
  - **10 轮**：10,016 个变量、442,496 个子句；编码 0.246s，子进程限时 8s **timeout**，未恢复任何密钥。
- **第二阶段部分密钥缩放（实验 #132）**：固定其余位、仅留最低 n 位主密钥未知的 10 轮 CNF：
  - n=8（已知 120 位）：**sat，0.008s**；
  - n=16（已知 112 位）：**timeout，8.026s**。
  即使已经给出 120 位密钥，SAT 才能轻松解出；n=16 已超时，距完整 128 位恢复更远。
- 结论：朴素 CNF 的 1 轮实例已经需要数秒，10 轮完整实例在 8 秒内无解，16-bit 未知密钥在 8 秒内也无解；加密 S-box 的直接表编码并非实用 10 轮攻击路径。**超时是限时负结果，不是不可能性证明，也不构成密钥恢复**。

### 2.6 经典差分/线性 wide-trail 上下界审计（第二阶段新增）

- 平台直接从 AES S-box 计算：最大 DDT = 4（单 S 盒最大差分概率 `2^-6`）；最大非零 LAT 绝对值 = 32（单 S 盒最大线性相关 `2^-3`）。
- 使用 wide-trail 活跃 S 盒下界（4 轮 25、6 轮 30、10 轮 55）：
  - 4 轮：单 trail 差分数据约 `2^150`，线性数据约 `2^150`；
  - 6 轮：约 `2^180`（差分/线性均）；
  - 10 轮：约 `2^330`（差分/线性均）。
- 这些单 trail 界远高于 `2^128` 穷举；虽然聚类/boomerang/积分/DS-MITM 可能优于单 trail 界，但经典差分/线性方向本身没有 10 轮黑盒实用路径。该结果只是成本/结构审计，不是密钥恢复。

## 3. 其他密码方法迁移评估

| 方法 | 来源 | 迁移评估 |
| --- | --- | --- |
| Cube / 高阶差分 | 流密码（Trivium/Grain/Ascon 等） | 已在 AES 上实测：仅 3 轮积分对照成立，10 轮随机 cube 无零和；不构成 10 轮攻击 |
| Yoyo game | Skipjack / Feistel / 通用 SPN | 已在 AES 上实测：4 轮精确成立，5/10 轮失败 |
| Subspace trail / invariant subspace | AES-like / PRINCE-like | 已在 AES 上实测：D0→C0→M0 精确 2 轮，下一轮秩 64 塌缩 |
| Value-MITM / 依赖分裂 | hash preimage MITM | 已计算：第 2 轮后状态字节依赖全 16 主密钥字节，无 disjoint split |
| 经典差分/线性 wide-trail 界 | 差分/线性密码分析 | 已实测/计算：S-box DDT=4、LAT=32；4/6/10 轮单 trail 数据界 2^150/2^180/2^330，远高于 2^128 |
| SAT / 代数方程 | 代数密码分析 | 已实测：1 轮 sat，10 轮 8s 超时；部分密钥缩放 n=8 sat（0.008s）、n=16 超时（8.026s）；朴素编码不可扩展 |
| Guess-and-Determine Rebound / free-start collision | AES-256-DM/MMO 哈希碰撞（ePrint 2026/2959，全 14 轮 2^60 time / 2^24 memory） | **不能直接迁移**：该攻击利用 free-start IV/消息自由度与哈希模式结构；标准单密钥 KPA 下没有这些自由度，不能把哈希碰撞复杂度当成 AES-128 密钥恢复 |

## 4. 本轮构思的杂糅算法尝试

| 杂糅设想 | 结果 |
| --- | --- |
| Dependency-MITM + 积分过滤 | 依赖表显示第 2 轮后无 disjoint value split；积分过滤最多到 6 轮；失败 |
| Cube + yoyo 过滤 | 10 轮随机 cube 呈随机分布；yoyo 仅 4 轮精确；失败 |
| Subspace trail + 外层 key guessing | 2 轮 trail 后第 3 轮即塌缩，外层猜测无法恢复 10 轮 key-independent 结构；失败 |
| Local inversion + cube/MITM 过滤 | 局部反演仅 partial-key 周期起点有效，全 128 位仍 ~2^64 顺序黑盒调用；过滤没有补上缺失原像；失败 |
| SAT + 猜测-确定字节约束 | 10 轮 CNF 超时；字节约束没有改变密钥编排扩散屏障；失败 |
| Biclique + SAT/matching 加速 | 公开 full-round 仍为 biclique 家族 ~2^126（改进 2^126.01 / 全码本 2^125.56）；SAT/matching 未提供靠拢实用 2^40 的加速；失败 |
| 结构化/大尺寸 cube + wide-trail 差分/线性过滤 | 13 个 10 轮 cube（含 16/20-bit 随机与结构化）全无零和；wide-trail 10 轮单 trail 数据界 `2^330`，远高于 2^128；失败 |

## 5. 边界与结论

- 本轮所有探针都是**标准单密钥黑盒 AES-128**（chosen/known plaintext，无故障、无相关密钥、无侧信道、无白盒/神经实现 oracle）下的负结果；没有恢复任何 10 轮黑盒密钥。
- 迁移方法确实在 AES 上复现了它们的**有限轮数**性质（3 轮积分、4 轮 yoyo、2 轮 subspace trail），但这些性质都不延伸到 10 轮，且都不是密钥恢复。
- 10 轮 wide-trail 结构下界 55 仍只是结构约束；fault-model DFA 的 10 轮密钥恢复（实验 #126）仍是故障注入模型结果，不是黑盒破解。
- 当前公开最佳单密钥 full-round AES-128 仍是 biclique 家族，约 `2^126`，相对 `2^128` 仅快约 1.8–2.4 bit，不构成实用破解。
- 相关文件：`docs/aes-blackbox-10-round-campaign.md`、`docs/aes-9-10-rounds.md`、`docs/aes-cryptanalysis.md`、`src/symagent/analysis/aes_method_transfer.py`、`tests/test_aes_method_transfer.py`。

## 6. 第三阶段：6–10 轮扩展尝试（2026-12-17 追加，实验 #136/#137）

**目标**：把已实现的 5 轮 retracing boomerang / yoyo 全密钥恢复向上推一轮以上，尝试扩展到 6–10 轮。

### 6.1 末轮剥离（5 轮攻击 → 6 轮 oracle）

- 6 轮标准 AES 可写成 `E6 = FinalRound ∘ E5_full`；若剥离末轮，再对输出应用 `InvMixColumns`，就得到标准 5 轮形式的 oracle（最后轮密钥变为 `InvMixColumns(K5)`）。平台已验证该等价关系在随机明文/4 个列旋转下成立（`stripping_equivalence_verified=true`）。
- **条件演示**：如果完整 16 字节末轮密钥 `K6` 已知/猜中（实验中使用真实 `K6`），则剥离后的 oracle 可以直接套用 5 轮 retracing-boomerang 攻击，0.131 秒恢复主密钥 `000102030405060708090a0b0c0d0e0f`（`known_final_key_demo.verified=true`）。
- **关键障碍**：末轮没有 MixColumns，16 个密文字节分别对应 16 个 `K6` 字节；单字节 K6 翻转就会改变 inner 状态（16/16 字节都受影响）。没有 `K6` 时必须猜完整 **16 字节 / 128 bit** 末轮密钥，朴素扩展代价至少 `2^128` 次密钥猜测（再加 5 轮攻击开销），比穷举更差，**不是实用的 6 轮攻击**；7–10 轮更无从谈起。

### 6.2 Wide-trail boomerang / retracing 单 trail 界（6–10 轮）

使用已证明的活跃 S 盒下界 1..10 轮（`[1,5,9,25,26,30,34,50,51,55]`）和 S-box 单盒最大 DP `2^-6`（线性相关同理 `2^-3`，平台 `wide_trail_bounds` 已复核）：

| 轮数 | best split | 标准 boomerang 单 trail 数据界 | retracing 单 trail 数据界 | 低于 2^128？ |
| ---: | --- | ---: | ---: | --- |
| 6 | 3+3 | 2^216 | 2^162 | 否 |
| 7 | 1+6 | 2^372 | 2^192 | 否 |
| 8 | 1+7 | 2^420 | 2^216 | 否 |
| 9 | 2+7 | 2^468 | 2^264 | 否 |
| 10 | 3+7 | 2^516 | 2^312 | 否 |

- 说明：这是**单 trail 宽 trail 界的粗界**，对 truncated/mixture boomerang 结构不紧（例如公开 6 轮 truncated boomerang 数据界为 2^59，远低于表中 2^162），因此不能用来证明所有 boomerang 变体都不行；但它说明单 trail 的 retracing/boomerang 路径在 6–10 轮均远高于 2^128，无法直接推向 10 轮。
- 本轮实际库记录：实验 **#136** `aes-method-transfer-20261217t125522`（completed/verified，7 个探针，约 33.6s）、重放 **#137** `aes-method-transfer-20261217t125600`；`reproduction_check` 通过；`contract-check 136 --record` **pass**（证据 #129）；`memory-sync` 后 137 条 active memory。
- 结论：**没有找到实用的 6 轮或 10 轮黑盒 AES-128 攻击**；当前平台可运行的最强 reduced-round 密钥恢复仍是 **5/10 轮 retracing boomerang（ACC）**（实验 #134/#135）。

## 6b. 第四阶段：结构性区分器与密钥编排桥接搜索（2026-12-17 追加，实验 #138/#139）

新增模块 `src/symagent/analysis/aes_structure_search.py`，并接入 method-transfer 探针 `structure_search`：

### 6b.1 Impossible differential 结构

- 字节级截断传播模型：单活跃字节输入 → 第 1 轮后仅 1 列活跃（4 字节）→ 第 2 轮后全部 16 字节活跃（[4,16]）。
- 结合 Biham–Keller 4 轮 impossible differential：若密文侧某个 shifted-column 对角集合（`SR(Col(c))`，平台列出四组 `{0,7,10,13}`, `{1,4,11,14}`, `{2,5,8,15}`, `{3,6,9,12}`）差分为零，则与中间全活跃状态矛盾。
- 实际 4 轮 AES 随机单字节差分对测试（实验 #138 快速配置 16 对，默认探针 64 对）：`zero_diagonal_hits=0`，与结构模型一致。
- 边界：这是 4 轮不可能差分结构验证；截断 impossible differential 在独立轮密钥模型下上界为 4 轮，公开 5 轮 ID 攻击已需约 2^29.5 数据 / 2^31 时间，不能推到 10 轮。

### 6b.2 密钥编排线性/仿射桥接搜索

- 收集 1410 组随机主密钥的全部 11 个 AES-128 轮密钥（11×16×8 = **1408 bit**），计算 GF(2) 线性秩与仿射秩：
  - `linear_rank = 448`
  - `affine_rank = 449`
  - `linear_relations_count = 960 = 1408 - 448`
- 解释：AES-128 密钥编排中，轮密钥比特的线性张成空间维数正好是 `K0 128 bit + 10 轮 × 32 bit SubWord 临时字 = 448 bit`；其余轮密钥字都是这些字的 XOR 组合（例如 `w5 = w1 xor w4`），因此存在 960 个已知的线性字异或关系。秩正好等于 448/449，说明**没有额外的隐藏全局线性/仿射桥接关系**；字节依赖仍是每个轮密钥字节依赖 5–7 个主密钥字节。
- 边界：这排除了“未发现的全局线性/仿射 key-schedule bridge”，但不排除非线性 S-box 桥接、差分/多集或 biclique 结构；不是密钥恢复，也不能推到 10 轮。

### 6b.4 Key-schedule 稀疏差分 activity 搜索（实验 #142/#143）

新增 CP-SAT 字节 activity 模型，搜索非零主密钥差分的 10 轮 AES-128 密钥编排中 SubWord 活跃 S 盒数量下界（允许两个活跃字节 XOR 抵消的 activity 松弛）：

- 求解状态 `optimal`，**最少活跃 SubWord S 盒 = 4**（10 轮 key schedule 共 40 个 SubWord S 盒）；
- 找到一个 10 轮稀疏 activity 模式：例如第 0 轮 word activity `['1111','1.11','1.11','..1.']`，之后多数轮只保留少量活跃位；
- 结论：AES-128 key schedule 确实存在非常稀疏的差分 activity 模式（4 个活跃 S 盒/10 轮），这解释了为什么 key-schedule 差分/双克立克类分析值得研究；但该模式依赖**密钥差分自由度**（related-key / chosen-key / biclique 型分析），不是标准单密钥 KPA/CPA 下可用的黑盒桥接，也没有给出 10 轮单密钥密钥恢复。
- 记录：实验 **#142** `aes-method-transfer-20261217t133915`（快速配置，约 3.5s，completed/verified）、重放 **#143** `aes-method-transfer-20261217t133925`；`reproduction_check` 通过；`contract-check 142 --record` **pass**（证据 #141）；`memory-sync` 后 143 条 active memory。
- 后续修正：activity 松弛允许 XOR 抵消时把活跃字节记为活跃，其具体 pattern 不一定是实际 byte-XOR/DDT 可实现的；精确模型与 DDT 可实现 trail 见 6d（实验 #144/#145）。

### 6b.3 记录

- 实验 **#138** `aes-method-transfer-20261217t131035`（快速配置，8 个探针，约 3.5s，completed/verified）
- 重放 **#139** `aes-method-transfer-20261217t131044`；`reproduction_check` 通过
- `contract-check 138 --record` **pass**（证据 #133）
- `memory-sync` 后 139 条 active memory
- 结论：结构区分器与密钥编排桥接搜索均未发现通往 10 轮黑盒 AES-128 的可用路径；完整 10 轮黑盒 AES-128 仍未破解。

## 6c. 第五阶段：S-box 非线性代数关系与方程规模审计（2026-12-17 追加，实验 #140/#141）

新增 `src/symagent/analysis/aes_algebraic_structure.py`，并接入 method-transfer 探针 `algebraic_structure`：

- 直接对 AES S-box 的 16 个输入/输出坐标位做 GF(2) 线性代数：
  - 8 个输出坐标的 ANF 次数均为 **7**（`sbox_degree=7`）；
  - 线性单项式 17 个，线性关系 **0**；
  - 二次单项式 137 个（`1 + 16 + 120`），秩 98，**二次关系 39 个**。
- 方程规模审计：
  - 10 轮 AES-128 key schedule 有 40 个 SubWord S-box；10 轮加密有 160 个 S-box；总计 **200 个 S-box**；
  - 每个 S-box 39 个二次关系 → 全 10 轮 key-schedule + cipher 约 **7800 个二次方程**；
  - 保守估计单对明密文下密码变量约 1600 bit，degree≤2 单项式约 **1,282,401** 个（含常数/二次项），方程/单项式比约 **0.006**；简单 XL/线性化远未达到 overdefined 条件；
  - key schedule 单独有 1560 个二次方程、448-bit 线性基（10 万级二次单项式），但仍允许 2^128 个密钥，不能单独恢复密钥。
- 结论：S-box 确实存在大量二次关系（39 个）和非线性 key-schedule 桥接，但把它们代入完整 10 轮系统后方程数相对线性化单项式严重不足；不构成实用的 10 轮黑盒破解路径。非线性 S-box/差分/多集/biclique 结构仍需其他方法，本轮没有找到 10 轮攻击。
- 记录：实验 **#140** `aes-method-transfer-20261217t132440`（快速配置，9 个探针，约 3.6s，completed/verified）、重放 **#141** `aes-method-transfer-20261217t132450`；`reproduction_check` 通过；`contract-check 140 --record` **pass**（证据 #137）；`memory-sync` 后 141 条 active memory。

## 6d. 第七阶段：Key-schedule 差分 DDT 可实现性与最优 trail（2026-12-17 追加，实验 #144/#145）

在 #142/#143 的字节 activity 松弛基础上，新增 `key_schedule_differential_exact_probe` 并接入 `structure_search`：

1. **精确 byte-XOR 位模型**：不再允许 activity 松弛中“两个活跃字节 XOR 抵消后仍记活跃”的虚假模式，而是用 8-bit 布尔变量逐位建模异或并统计活跃 SubWord S 盒。CP-SAT 求得 `status=optimal`，**最少活跃 SubWord S 盒仍为 4**（10 轮 key schedule 共 40 个）。注意：松弛模型给出的某个具体 activity pattern 未必可按实际字节异或实现；精确模型给出的最优 pattern 为例如第 0 轮词 activity `['.111','.1.1','...1','...1']`。
2. **AES S-box DDT 可实现 trail**：对精确最优 pattern 加入 AES S-box DDT 约束（`DDT[a][b] > 0`），CP-SAT 找到 4 个活跃 SubWord S 盒全部取 DDT 计数 4 的 trail：
   - 主密钥差分：`00a7241600a700160000001600000016`
   - 活跃 SubWord S 盒（轮次、S-box 列、输入差分→输出差分、DDT 计数）：
     - 第 1 轮，j=2：`0x16 → 0x24`，DDT=4
     - 第 3 轮，j=0：`0xa7 → 0x3f`，DDT=4
     - 第 4 轮，j=3：`0x3f → 0x16`，DDT=4
     - 第 7 轮，j=0：`0xa7 → 0x3f`，DDT=4
   - 每盒差分概率 `4/256 = 2^-6`，DDT 乘积 trail weight = `(2^-6)^4 = 2^-24`。
   - **最优性**：精确模型已证明任意非零主密钥差分 trail 活跃 SubWord S 盒数 ≥ 4，且 AES S-box 差分均匀度最大为 4（单盒概率 ≤ `2^-6`），故 DDT 乘积权重上界为 `2^-24`；上述 trail 达到该上界（`global_probability_optimal=true`）。
3. **具体密钥见证**：Z3 求解具体 AES-128 密钥编排，找到 base key `ea26c4ffd62ef1f4e55d6eed8a07a986`；用平台 `aes.expand_key` 验证 `K` 与 `K ⊕ ΔK` 的全部 11 个轮密钥差分与 trail 预测完全一致（`round_key_differences_match=true`）。
4. **边界**：这是**密钥差分自由度**下的 key-schedule 差分结构（related-key / chosen-key 分析、biclique 型研究），不是标准单密钥黑盒模型下可观测的 oracle 行为，也没有给出 10 轮单密钥密钥恢复；即使与 10 轮 cipher 的 wide-trail 单 trail 界（数据约 `2^330`）结合也远高于 `2^128`。因此本轮仍未找到 10 轮黑盒 AES-128 的实用攻击路径。
5. **记录**：实验 **#144** `aes-method-transfer-20261217t135651`（快速配置，约 6.3s，completed/verified，9 个顶层探针，`structure_search` 内含新增 `key_schedule_differential_exact` 子探针）、重放 **#145** `aes-method-transfer-20261217t135703`；`reproduction_check` 通过；`contract-check 144 --record` **pass**（证据 #145）；`memory-sync` 后 145 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、145 个实验、145 条证据、145 条活跃记忆、14 类声明契约、scorecard 91.92/100。

## 6e. 第八阶段：Related-key cipher 差分延伸界（2026-12-17 追加，实验 #146/#147）

新增 `related_key_cipher_differential_probe`，检验上一节 4 活跃 key-schedule DDT trail 能否延伸成完整的 10 轮 related-key 差分特征：

- 固定该 trail 的 11 个轮密钥差分（`00a72416...` 等），对完整 10 轮 AES-128 差分传播建立**精确 byte-XOR 位级 activity 松弛模型**：
  - 初始状态差分自由（等价于 related-key 模型下明文差分自由）；
  - 每轮 S-box 输出差分在输入活跃时取任意非零字节（忽略 DDT，仅保留 active/nonzero），因此 CP-SAT 的最优值是所有 DDT 可实现 related-key 特征的下界；
  - ShiftRows/MixColumns 线性层逐位精确建模；运行时用 `aes.xtime` 与 `aes.gf_mul(x,3)` 对全部 256 字节值验证位项表（`mixcolumns_linear_terms_verified=true`）。
- 实测（4s 限时 CP-SAT，status=feasible）：找到 66 个活跃 cipher S 盒的可行解，同时求解器给出**已证明的对偶下界 35**（`active_cipher_sboxes_lower_bound=35`，`best_active_cipher_sboxes_found=66`）。
- 因此任何与该 key-schedule 差分兼容、DDT 可实现的单条 10 轮 related-key 差分特征至少需要 **35 个活跃 cipher S 盒**；按单盒最大 DDT 概率 `4/256 = 2^-6`：
  - 单 trail DP ≤ `2^(-6×35) = 2^-210`
  - 数据量 ≥ `2^210`（若再乘 key-schedule trail weight `2^-24`，联合特征 ≤ `2^-234`）
  - 均远高于 `2^128`，不是实用的 related-key 差分攻击。
- 边界：这是**单 trail related-key 差分**负界，不排除 boomerang/clustering 或其他密钥差分，更不是标准单密钥黑盒 AES-128 破解或 10 轮密钥恢复。
- 记录：实验 **#146** `aes-method-transfer-20261217t141402`（快速配置，约 10.2s，completed/verified）、重放 **#147** `aes-method-transfer-20261217t141419`；`reproduction_check` 通过；`contract-check 146 --record` **pass**（证据 #149）；`memory-sync` 后 147 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、147 个实验、149 条证据、147 条活跃记忆、14 类声明契约、scorecard 91.97/100。

## 6f. 第九阶段：内部差分 / 旋转对称迁移与其他密码方法补充评估（2026-12-17 追加，实验 #148/#149）

新增模块 `src/symagent/analysis/aes_internal_differential.py` 并接入 method-transfer 新探针 `internal_differential`，对应其他密码家族的两类典型方法：

1. **内部差分（internal differential：Keccak / Grøstl / ECHO / PAEQ 等并行分量结构）**
   - 概念：内部差分不是比较两个明文的差，而是追踪**同一状态内部并行分量之间**的差（例如 Keccak 的 z 轴周期对称、PAEQ 并行 AES 分支间的 Hamming 差），依赖状态在轮函数下保持周期/对称。
   - AES 对应测试：AES 线性层 `L = MixColumns ∘ ShiftRows` 与哪些自然字节置换交换？
     - 交换：`colrot1`, `colrot2`, `colrot3`（列循环旋转）；因此存在两个非平凡列周期子空间：
       - 周期 1（4 列完全相同）：**32-bit** 子空间；
       - 周期 2（列 0=2，列 1=3）：**64-bit** 子空间。
     - 不交换：`rowrot1/2/3`、`transpose`、`reverse_columns`、`reverse_rows`。
     - 两个列周期子空间在**无密钥轮**下与 SubBytes、线性层兼容（`linear_layer_invariant=true`、`subbytes_invariant=true`）。
   - **密钥编排破坏对称**：对周期 1 和周期 2 各采样 48 个对称主密钥，展开 11 个轮密钥：
     - round 0：`48/48` 轮密钥对称（因为主密钥本身对称）；
     - rounds 1–10：**全部 `0/48`** 对称。Rcon 与 SubWord 在首轮扩展后即破坏列对称，与 Keccak 非周期轮常数破坏周期对称类似，但 AES 在更早的轮密钥扩展处断裂。
   - **标准密钥下立即破坏**：48 组随机标准密钥 + 周期 2 对称明文：
     - 初始明文对称：`48/48`；
     - 初始 AddRoundKey 后对称：**`0/48`**；
     - 第 1 轮 / 第 10 轮后对称：`0/48`；
     - 内部差分投影 `Δ_int = (col0⊕col2, col1⊕col3)` 为全零的次数：initial/r1/r10 全为 `0`；
     - 内部差分平均活跃字节（8 字节投影）：initial/r1/r10 = `7.9792 / 7.9792 / 7.9792`（随机基线 `7.9688`），即初始密钥加法后立即满权重、无稀疏尾部。
   - **弱密钥示例**：对称主密钥 `597337203bede9b3597337203bede9b3`、对称明文 `c746545528543470c746545528543470`：K0 对称=true，K1 对称=false；初始 ARK 后状态对称=true；第 1 轮 SubBytes/ShiftRows/MixColumns 后（加 K1 前）对称=true；加 K1 后对称=false；10 轮后=false。即对称性最多维持一个无密钥轮变换，无法形成 10 轮内部差分特征。

2. **旋转密码分析（rotational cryptanalysis：ARX 密码方向）**
   - ARX 方法依赖比特旋转与模加/异或的交换性；在 AES 上直接检验字节内比特旋转 `ROTL_r`：
     - S-box 对 r=1..7 的满足 `S(ROTL_r(x)) = ROTL_r(S(x))` 的 x 数量分别为 `1, 1, 0, 2, 0, 1, 1`（最多 2/256），无任何精确旋转对称；
     - MixColumns 与所有 r=1..7 的逐字节比特旋转均不交换。
   - 结论：ARX 旋转密码分析不能直接迁移到 AES。

3. **其他密码方法的补充评估（transfer matrix 新增行）**
   - **Bit-based division property / MILP integral（PRESENT/GIFT/RECTANGLE/SKINNY 方向）**：对 128-bit AES 做 bit-based MILP/SAT 搜索代价远高于现有 integral/cube 探针；已有的 3/4 轮 Square 对照、10 轮 cube 无零和与文献结论一致，未发现可迁移到 10 轮密钥恢复的路径。
   - **Reflection cryptanalysis（PRINCE 类正反向相同轮函数）**：AES 正反轮函数不相同（各轮密钥不同、末轮无 MixColumns、无对合密钥对称），不适用。
   - 至此 method-transfer 顶层探针为 **10 个**（`internal_differential` 新增），transfer matrix 增加内部差分、division property 评估与 reflection 评估行。

4. **记录**：实验 **#148** `aes-method-transfer-20261217t143204`（快速配置，约 10.2s，completed/verified）、重放 **#149** `aes-method-transfer-20261217t143220`；`reproduction_check` 通过；`contract-check 148 --record` **pass**（证据 #153）；`memory-sync` 后 149 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、149 个实验、153 条证据、149 条活跃记忆、14 类声明契约、scorecard 91.57/100。

## 6g. 第十阶段：BCT boomerang 连通性、弱密钥对称轮密钥连续串与结构拼接（2026-12-17 追加，实验 #150/#151）

新增模块 `src/symagent/analysis/aes_hybrid_splices.py` 并接入 method-transfer 顶层探针 `hybrid_splices`，尝试了几种新的结构拼接与自己的构思：

1. **Boomerang Connectivity Table（BCT）完整计算**
   - 对 AES S-box 全部 255×255 非零 `(a,b)` 对计算 BCT：
     - `bct_max = boomerang_uniformity = 6`；
     - 非零 BCT 对数量 `32385 = 255×127`；
     - 计数直方图 `{2: 31620, 4: 255, 6: 510}`；
     - 示例最大对 `(a,b) = (0x01,0x06)`，BCT=6；
     - 最大 switch 概率 `6/256 = 2^-5.415`（对比 DDT 最大 `4/256 = 2^-6`，仅 1.5 倍）。
   - 拼接评估：BCT 的 1.5 倍因子无法抵消 10 轮 wide-trail 活跃 S 盒爆炸；已有 10 轮 boomerang/retracing 单 trail 数据界 `2^516 / 2^312` 仍远高于 `2^128`；5 轮 retracing 基线也无法靠 BCT 修复 6 轮以上 `2^128` 外轮密钥猜测屏障。

2. **自己的构思：弱密钥列对称轮密钥连续串搜索**
   - 周期 2 列对称（列 0=2、列 1=3）轮密钥最多能连续出现几轮？用 Z3 对全部 8 个 4 连续窗口（rounds 0–3 到 7–10）检查：
     - **全部 8 个窗口均 UNSAT**，不存在 4 个连续周期 2 对称轮密钥；
     - 存在 3 连续对称轮密钥的弱密钥见证：
       - 全零密钥 `00000000000000000000000000000000`：对称轮密钥为 rounds `[0,1,2]`（K0/K1 还是周期 1，K2 周期 2）；
       - 密钥 `62636363000000000000000000000000`：对称轮密钥为 rounds `[1,2,3]`（周期 2）。
     - 因此最长连续对称轮密钥数 = **3**，内部对称状态最多维持 **2 个完整轮**。
   - 具体零密钥持久性验证（周期 2 对称明文 `00112233445566770011223344556677`）：
     - 轮密钥对称（period2）：`[True, True, True, False, ...]`；
     - 状态对称：初始 ARK 后 True，round 1 后 True，round 2 后 True，**round 3 后 False**，round 10 后 False。
   - 结论：即使考虑弱密钥，列对称内部差分也只能存活 2 个完整轮，无法形成 10 轮内部差分特征或密钥恢复。

3. **其他拼接评估**
   - **稀疏 key-schedule DDT trail + boomerang/BCT**：相关密钥 cipher 单 trail 活跃 S 盒下界 ≥35（单 trail DP ≤2^-210，实验 #146）仍然成立；BCT 因子 1.5 不改变高阶复杂度，负结果。
   - **弱密钥内部对称连续串 + 内部差分**：最长 3 连续对称轮密钥/2 完整轮，负结果。
   - **列对称子空间 + 单密钥差分**：周期 1（32-bit）/周期 2（64-bit）子空间虽在无密钥轮保持，但标准密钥初始 AddRoundKey 即破坏（实验 #148：0/48 存活），负结果。
   - **BCT-aware 5 轮 retracing boomerang 扩展**：5 轮 ACC 基线仍无法扩展到 6–10 轮，负结果。

4. **记录**：实验 **#150** `aes-method-transfer-20261217t144949`（快速配置，约 21.4s，completed/verified，11 个顶层探针）、重放 **#151** `aes-method-transfer-20261217t145016`；`reproduction_check` 通过；`contract-check 150 --record` **pass**（证据 #157）；`memory-sync` 后 151 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、151 个实验、157 条证据、151 条活跃记忆、14 类声明契约、scorecard 91.51/100。

## 6h. 第十一阶段：Related-key boomerang 分拆界（2026-12-17 追加，实验 #152/#153）

在 `aes_structure_search.py` 新增 `related_key_boomerang_split_probe`，把上一阶段 4 活跃 key-schedule DDT trail 固定轮密钥差分后用于 related-key boomerang 分拆审计：

- 对分拆 `3+7`、`5+5`、`7+3`（总 10 轮），分别对上半段和下半段建立部分轮精确 byte-XOR 位级 activity 松弛模型：
  - 每段输入状态差分自由（段首可视为任意的中间/明文/密文差分）；
  - 段内逐轮经过 SubBytes（忽略 DDT，仅 active/nonzero）、ShiftRows、MixColumns 和固定轮密钥差分 AddRoundKey；
  - 每段限时 1s，取求解器**对偶下界**作为活跃 cipher S 盒下界。
- 实测结果（实验 #152）：

| 分拆 | 上半段下界 | 下半段下界 | 合计下界 | 标准 boomerang 数据下界 |
| --- | ---: | ---: | ---: | ---: |
| 3+7 | 11（optimal） | 25（feasible dual） | 36 | `2^432` |
| 5+5 | 21（optimal） | 17（feasible dual） | 38 | `2^456` |
| 7+3 | 28（feasible dual） | 7（optimal） | 35 | `2^420` |

- 计算方式：单活跃 S 盒最大 DP `2^-6`，标准 boomerang 概率 `p^2 q^2` 给出数据下界 `2^(12*(LB_upper+LB_lower))`；三个分拆最小数据下界为 **`2^420`**，远高于 `2^128`。
- BCT 最大 switch 概率因子仅 `1.5`（`6/256` vs `4/256`），无法跨越 420 bit 以上的差距；5 轮 retracing 基线也无法由此扩展到 6–10 轮。
- 边界：这是固定 key-schedule trail 的 **related-key boomerang 单特征负界**（密钥差分自由度），不排除多特征/聚类 boomerang 或其他密钥差分，也不是标准单密钥黑盒 10 轮密钥恢复。

**记录**：实验 **#152** `aes-method-transfer-20261217t150447`（快速配置，约 25.3s，completed/verified）、重放 **#153** `aes-method-transfer-20261217t150518`；`reproduction_check` 通过；`contract-check 152 --record` **pass**（证据 #161）；`memory-sync` 后 153 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、153 个实验、161 条证据、153 条活跃记忆、14 类声明契约、scorecard 91.56/100。

## 6i. 第十二阶段：Key-schedule 不动点 / Slide 自相似审计与新增方法评估（2026-12-18 追加，实验 #154/#155）

新增模块 `src/symagent/analysis/aes_self_similarity.py` 并接入 method-transfer 顶层探针 `self_similarity`，测试来自“重复轮密钥/自相似密码”的 **slide attack** 思路能否迁移到 AES-128：

- Slide attack 需要轮函数在相同密钥下重复（钥匙编排短周期/相同轮密钥）。AES-128 的 10 个轮密钥通常不同且钥匙编排含逐轮变化的 Rcon。
- 精确求解单轮 key-schedule 更新的不动点 `F_r(K)=K`（即 `K_{r-1}=K_r`）：
  - 固定点方程强制 `w0=w1=w2=0`，`w3=[0x52, InvSBox[Rcon_r], 0x52, 0x52]`；
  - 对每个扩展轮 r=1..10，恰好存在 1 个固定轮密钥状态和 1 个对应主密钥；
  - 共 **10 个弱密钥**，每个只有**一对相邻相等轮密钥** `K_{r-1}=K_r`；
  - 10 个固定轮密钥状态因 Rcon 不同而互异（distinct states=10），所以**不存在 3 个连续相等轮密钥**，最大连续相等轮密钥数 = **2**；
  - 弱密钥类大小 10 / 2^128，占比 log2 ≈ **-124.678**，可忽略；且 AES 末轮没有 MixColumns，不满足 slide 自相似条件。
- 10 个弱密钥示例（扩展轮 r、Rcon、主密钥、相等轮密钥对）：
  - r=1, Rcon=0x01, master `00000000000000000000000052095252`, equal pair `[0]`
  - r=2, Rcon=0x02, master `030000000000000000000000526a5252`, equal pair `[1]`
  - r=3, Rcon=0x04, master `03000000060000000000000052305252`, equal pair `[2]`
  - r=4, Rcon=0x08, master `0f0000000a0000000c00000052bf5252`, equal pair `[3]`
  - r=5, Rcon=0x10, master `0f0000d60a0000000c0000004a7c5252`, equal pair `[4]`
  - r=6..10 对应 Rcon `20/40/80/1b/36`，见实验报告；全部经 `aes.expand_key` 复核。
- 结论：slide/自相似攻击对标准 10 轮 AES-128 不可迁移；少量弱密钥无法构成实用攻击。

**其他方法补充评估（transfer matrix 新增行）**：
- **Mixture differential / exchange attack（AES-like 方向）**：公开结果集中在 5–6 轮（如 6 轮 AES 2^22.88 数据 / 2^70.74 时间）；已有 4 轮 yoyo 精确性质、5 轮 retracing 全密钥基线和 10 轮 cube 负结果已覆盖该家族的迁移边界，未找到 10 轮密钥恢复路径。
- **Zero-correlation linear / differential-linear（一般分组密码方向）**：现有 wide-trail 10 轮线性单 trail 数据界 2^330（DDT=4、LAT=32）、impossible differential 结构止步 4 轮，未发现可实用 10 轮的零相关/差分-线性路径。

**记录**：实验 **#154** `aes-method-transfer-20261218t143656`（快速配置，约 41.3s，completed/verified，12 个顶层探针）、重放 **#155** `aes-method-transfer-20261218t143747`；`reproduction_check` 通过；`contract-check 154 --record` **pass**（证据 #165）；`memory-sync` 后 155 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、155 个实验、165 条证据、155 条活跃记忆、14 类声明契约、scorecard 91.39/100。

## 6j. 第十三阶段：AES S-box 差分-线性连通表（DLCT）审计（2026-12-18 追加，实验 #156/#157）

新增模块 `src/symagent/analysis/aes_differential_linear.py` 并接入 method-transfer 顶层探针 `differential_linear`，测试来自差分-线性密码分析（Bar-On–Dunkelman–Keller–Weizman, ToSC 2019）的 DLCT 方法：

- 定义：`DLCT[a][b] = Σ_x (-1)^{<b, S(x)⊕S(x⊕a)>}`；对 b=0 恒为 256（平凡零掩码）；对 a,b≠0 的最大绝对值给出 S-box 差分-线性均匀度。
- 对每个非零 a，用 FWHT 对导数分布 `cnt_a[d] = #{x : S(x)⊕S(x⊕a)=d}` 做 Walsh-Hadamard 变换精确计算全部 65025 个非零 (a,b) 对：
  - `dlct_max_abs_nontrivial = dlct_uniformity_nontrivial = 32`；
  - 归一化偏差 `32/256 = 2^-3`（`dlct_max_normalized_bias_log2 = -3.0`）；
  - 直方图：`{8: 21420, 16: 18870, 24: 13260, 32: 3315}`；
  - 非零值对 `56865`，零值对 `8160`，总 `65025 = 255×255`；
  - 最大示例对 `(a,b) = (0x01, 0x07)`，带符号值 `-32`；
  - 与 LAT 最大值 32、DDT 最大值 4 对比：DLCT 最大幅值与 LAT 最大幅值相同（2^-3）。
- 结论：在 S-box 层 DLCT 是紧的（最大偏差 2^-3），没有比现有线性/差分界更优的异常结构；AES 的 wide-trail 扩散仍主导 10 轮复杂度（10 轮线性/差分单 trail 数据界约 2^330，related-key/boomerang 负界仍远高于 2^128）。DLCT 差分-线性方向不构成实用 10 轮黑盒密钥恢复路径。
- **记录**：实验 **#156** `aes-method-transfer-20261218t155832`（快速配置，约 91.9s，completed/verified，13 个顶层探针）、重放 **#157** `aes-method-transfer-20261218t160021`；`reproduction_check` 通过；`contract-check 156 --record` **pass**（证据 #169）；`memory-sync` 后 157 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、157 个实验、169 条证据、157 条活跃记忆、14 类声明契约、scorecard 91.34/100。

## 6k. 第十四阶段：Mixture differential / exchange 交换恒等式与 4 轮交换-差分关系审计（2026-12-18 追加，实验 #158/#159）

新增模块 `src/symagent/analysis/aes_mixture_exchange.py` 并接入 method-transfer 顶层探针 `mixture_exchange`，实际实现并验证 ToSC 2018 mixture differential / Asiacrypt 2019 exchange attack 的底层交换恒等式：

- 定义交换算子：
  - **对角交换** `ρ_d^v(a,b)`：在 `SR(a), SR(b)` 中交换被选列（对应原状态的对角），再 `SR^{-1}`；
  - **列交换** `ρ_c^v(a,b)`：直接交换被选列；
  - **混合交换** `ρ_m^v(a,b) = a ⊕ L(select_columns(L^{-1}(a)⊕L^{-1}(b), v))`，其中 `L = MixColumns ∘ ShiftRows`。
- 对 48 组随机密钥/状态/交换掩码验证：
  - **Lemma 1**（1 轮 full round 对角交换→列交换）：`R(ρ_d^v(a,b)) = ρ_c^v(R(a),R(b))`，匹配 **48/48**；
  - **Lemma 2**（1 轮列交换→混合交换）：`R(ρ_c^v(a,b)) = ρ_m^v(R(a),R(b))`，匹配 **48/48**；
  - **Theorem 1**（2 轮对角交换→混合交换）：`R^2(ρ_d^v(a,b)) = ρ_m^v(R^2(a),R^2(b))`，匹配 **48/48**；
  - **4 轮交换-差分关系**：`ν(R^4(a)⊕R^4(b)) = ν(R^4(ρ_d(a,b))⊕R^4(ρ_d(b,a)))`（`ν(s)` 为 `L^{-1}(s)` 的非零列指示向量），匹配 **48/48**。
- 说明：4 轮交换关系是 4 轮 mixture/exchange 区分器的结构基础；随机状态下出现“非平凡零列”事件的概率约 `2^-32`，48 次抽样中为 0 次（关系本身是精确恒等式，不依赖抽样事件）。公开 5 轮 exchange attack 需要额外 `2^-24..2^-32` 概率，6 轮结果仍为区分器而非 10 轮密钥恢复；已有的 4 轮 yoyo、5 轮 retracing 基线与 10 轮负结果已覆盖该族边界。
- 结论：mixture/exchange 的精确结构只延伸到 4 轮，不能迁移为 10 轮标准单密钥黑盒攻击。

**记录**：实验 **#158** `aes-method-transfer-20261218t161306`（快速配置，约 89.7s，completed/verified，14 个顶层探针）、重放 **#159** `aes-method-transfer-20261218t161453`；`reproduction_check` 通过；`contract-check 158 --record` **pass**（证据 #173）；`memory-sync` 后 159 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、159 个实验、173 条证据、159 条活跃记忆、14 类声明契约、scorecard 91.29/100。

## 6l. 第十五阶段：S-box 代数免疫 / 低次零化子审计（2026-12-20 追加，实验 #160/#161）

新增模块 `src/symagent/analysis/aes_algebraic_immunity.py` 并接入 method-transfer 顶层探针 `algebraic_immunity`，实现来自流密码/代数攻击的 algebraic immunity（AI）计算：

- 对 8 变量布尔函数 `f`（S-box 输出坐标或其非零线性组合），精确计算 `AI(f)`：存在非零 `g` 满足 `g·f=0` 或 `g·(1+f)=0` 的最小次数 `d`；通过 GF(2) 上次数 ≤d 单项式在 `f=1` 与 `f=0` 支撑上的求值矩阵秩判定。
- 结果：
  - 8 个输出坐标函数 `AI = 4`（全部 8/8）；
  - 全部 `255` 个非零输出坐标线性组合的 AI 直方图 `{4: 255}`，`min AI = max AI = 4`；
  - 不存在次数 ≤3 的零化子（`degree_le3_annihilator_exists=false`）。
- 结论：AES S-box 不存在低次（≤3）零化子；结合已有二次关系/方程规模审计（每 S-box 39 个二次关系、10 轮共约 7800 个二次方程 vs 度≤2 线性化约 128 万单项式，ratio≈0.006），基于低次零化子的代数攻击不构成实用 10 轮黑盒密钥恢复路径。

**记录**：实验 **#160** `aes-method-transfer-20261220t053941`（快速配置，约 92.5s，completed/verified，15 个顶层探针）、重放 **#161** `aes-method-transfer-20261220t054131`；`reproduction_check` 通过；`contract-check 160 --record` **pass**（证据 #177）；`memory-sync` 后 161 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、161 个实验、177 条证据、161 条活跃记忆、14 类声明契约、scorecard 91.24/100。

## 6m. 第十六阶段：中国玄学/术数启发式对照审计（2026-12-24 追加，实验 #162/#163）

按“试试梅花易数一类中国以前玄学算法能否加快 AES 破解”的要求，新增 `src/symagent/analysis/aes_divination_heuristics.py`，接入 method-transfer 顶层探针 `divination_heuristics`，把 5 种中国传统术数实现成**确定性的公开数据→候选字节流映射**，在公平对照下检测是否相对随机猜测有加速：

1. **梅花易数**：数字起卦（上卦/下卦/动爻）、本卦/变卦/互卦（6-bit 卦象拼字节流）；
2. **六爻纳甲**：三枚铜钱六爻（6/7/8/9 爻，阴阳与动爻，本卦/变卦/动爻掩码）；
3. **奇门遁甲（简化）**：洛书九宫飞泊、八门、九星映射；
4. **天干地支/五行**：六十甲子、天干地支与五行映射；
5. **先后天八卦/洛书数理**：先后天八卦数与洛书九宫组合映射。

每个方法在相同的 48 组随机 AES-128 公钥上下文（随机真密钥、明密文对）上测试：

- **可复现/变异性**：同上下文流一致；不同上下文流变化；
- **AES key-byte 候选排序**：将术数流转为 0..255 候选字节排列，统计真实主密钥目标字节的排名；均匀随机期望平均 127.5/256；
- **候选 128-bit 密钥 Hamming 距离**：用术数流产生 16 字节候选密钥，对比真实密钥（均匀随机期望 64/128 bit）；
- **10 轮 cube 选择**：用术数流选择 16 个明文字节/比特位置，计算 10 轮完整 AES 的 16-bit cube XOR 和，检查是否出现零和（历史随机/结构化 cube 均未出现）。

实测（实验 #162，trials=48）：

| 方法 | key-byte 平均排名 /256 | z | Hamming /128 | z | 10 轮 cube 零字节数 | all_zero |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 梅花易数 | 112.77 | -1.38 | 64.48 | 0.59 | 0 | false |
| 六爻纳甲 | 144.13 | 1.56 | 63.48 | -0.64 | 0 | false |
| 奇门遁甲（简化） | 137.54 | 0.94 | 65.10 | 1.35 | 0 | false |
| 干支五行 | 111.44 | -1.51 | 65.58 | 1.94 | 0 | false |
| 先后天八卦/洛书 | 104.69 | -2.14 | 63.10 | -1.10 | 0 | false |

- 所有排名/Hamming 距离都在随机猜测的统计涨落范围内（|z| < 2.2，阈值 4.0）；5 种术数选出的 16-bit 10 轮 cube 全部非零和（zero bytes=0）。
- **结论**：这些术数系统不包含任何关于 AES 密钥的密码学信息，未测得对密钥搜索或 10 轮 cube 分析的加速；作为文化/启发式对照实验记录为负结果，不构成、也不应被表述为 AES 破解或密钥恢复。

**记录**：实验 **#162** `aes-method-transfer-20261224t093312`（快速配置，约 45.5s，completed/verified，16 个顶层探针）、重放 **#163** `aes-method-transfer-20261224t093407`；`reproduction_check` 通过；`contract-check 162 --record` **pass**（证据 #181）；`memory-sync` 后 163 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、163 个实验、181 条证据、163 条活跃记忆、14 类声明契约、scorecard 91.19/100。

## 6n. 第十七阶段：阴阳/太极/五行生克/洛书对宫/卦变启发式对照审计（2026-12-24 追加，实验 #164/#165）

按“参考算命，设计阴和阳对立这类方法试试”的要求，新增 `src/symagent/analysis/aes_yin_yang_heuristics.py` 并接入 method-transfer 顶层探针 `yin_yang_heuristics`，实现 5 种受阴阳对立等传统观念启发的确定性公开上下文映射：

1. **阴阳对立/互补** `yinyang_complement`：按上下文奇偶交替取字节或其按位补码 `~x`；
2. **太极两仪四象/Thue-Morse** `taiji_sixiang`：Thue-Morse 奇偶与四象符号 `00/01/10/11 → 0x00/0x55/0xAA/0xFF`；
3. **五行生克循环** `wuxing_shengke`：阳走相生 `+1 mod 5`，阴走相克 `+2 mod 5`，映射五行基值；
4. **洛书九宫对宫（合十）** `luoshu_duigong`：洛书飞泊，阴阳位切换对宫 `n ↔ 10-n`；
5. **八卦错卦/综卦互变** `bagua_cuogua_zonggua`：六爻本卦、错卦（全爻翻转 `^0x3F`）、综卦（爻序反转）。

测试与术数审计同类：48 组随机 AES 密钥/明密文上下文，统计 key-byte 候选排名（期望 127.5/256）、**阴阳互补成对候选排序**（把 128 对 `(x, 255-x)` 按术数流排序再展开为 256 个候选，期望 127.5/256）、128-bit 候选密钥 Hamming 距离（期望 64/128）、以及术数流选出的 16-bit 10 轮 cube 零和；另检查 AES 结构层面的“对立对称”：

- **S-box 对立运算**：`S(~x)=~S(x)` 匹配 **2/256**；位反转匹配 **0/256**；半字节交换匹配 **2/256**；`S(x)⊕S(~x)` 有 127 个不同值、最大频次 4（非恒定，无简单互补结构）；
- **Key schedule 互补**：随机密钥 `K` 与 `~K` 的 11 个轮密钥中，除 round 0 的平凡互补外，rounds 1–10 互补匹配数 **0**；
- **密文互补**：`E(~P,~K)` 与 `E(P,K)` 的平均 Hamming 距离 **62.81/128**（随机基线 64，z=-1.45），无互补关系。

实测（实验 #164，trials=48）：

| 方法 | key-byte 排名 /256 | z | 互补对候选排名 /256 | z | Hamming /128 | z | 10 轮 cube 零字节 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 阴阳互补 | 138.27 | 1.01 | 126.23 | -0.12 | 65.25 | 1.53 | 0 |
| 太极四象 | 104.73 | -2.13 | 127.81 | 0.03 | 63.75 | -0.31 | 0 |
| 五行生克 | 117.17 | -0.97 | 114.35 | -1.23 | 64.63 | 0.77 | 0 |
| 洛书对宫 | 123.27 | -0.40 | 128.52 | 0.10 | 64.17 | 0.20 | 0 |
| 错卦/综卦 | 121.77 | -0.54 | 135.23 | 0.72 | 64.65 | 0.79 | 0 |

所有指标与随机猜测统计一致（|z|≤2.14），5 个 10 轮 16-bit cube 均非零和（零字节数 0）。结论：阴阳对立/互补、五行、洛书、卦变等启发式均无实测加速，AES 也不存在简单互补/镜像对称可利用；作为文化启发式对照实验记录为负结果。

**记录**：实验 **#164** `aes-method-transfer-20261224t095050`（快速配置，约 29.8s，completed/verified，17 个顶层探针）、重放 **#165** `aes-method-transfer-20261224t095127`；`reproduction_check` 通过；`contract-check 164 --record` **pass**（证据 #185）；`memory-sync` 后 165 条 active memory。当前统计：337 篇文献、214 条攻击记录（168 verified）、165 个实验、185 条证据、165 条活跃记忆、14 类声明契约、scorecard 91.14/100。

## 7. 追加文献观察（2026-08，ePrint 2026/1759）

检索到 *Revisiting the Transferability of Chosen- to Known-plaintext Attacks and Applications to Round-reduced AES*（ePrint 2026/1759）。该方向研究如何把 chosen-plaintext 攻击迁移到 known-plaintext 模型，报告了 7 轮 AES-128 的 DS-MITM 等结果（约 2^125 时间 / 2^124 数据量级），但仍未威胁完整 10 轮 AES，也不是本平台可直接本地复现的实用攻击。该文献可作为后续“CP→KP 迁移”理论研究的方向，不改变本轮负结果。
