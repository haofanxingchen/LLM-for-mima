# SymAgent 平台科学基准测试与可复现证据报告（Wave 1 + Wave 2 + Wave 3）

> **生成时间**：`2026-12-30T03:35:50Z` · **随机种子**：`2026` · **总耗时**：`187.925s`
> **复现命令**：`python scripts/run_research_benchmarks.py` · **原始 JSON 凭证**：[`data/platform_research_benchmarks.json`](../data/platform_research_benchmarks.json)
> **科学边界说明**：本报告中全部数值均由 SymAgent 内置真实密码实现与完备 CP-SAT / PySAT / Z3 / FWHT 引擎现场实测生成；所有缩减轮实验仅刻画对应轮数下的精确数学性质与统计行为，绝不外推为全轮破译。

## 执行摘要（Key Quantitative Findings）

| 实验编号 | 研究维度 | 实测覆盖规模 | 核心结论与核验状态 |
| --- | --- | --- | --- |
| **Exp 1** | 通用 SPN 差分/线性壳聚类（`spn_hull`） | 20 SPN 差分壳 + 11 SPN 线性壳 | 检出 **7/20** 差分聚类与 **4/11** 线性聚类，最大差分聚类增益 **+2.585 bits**，全部验证=`True` |
| **Exp 2** | Fresh-Key 实测统计校准与阴性对照（`empirical_verifier`） | 8 差分校准 + 3 高轮阴性对照 + 4 回旋镖 + 3 DL | 8/8 低轮差分双半样本确认=`True`，3/3 高轮阴性对照 0 误报=`True` |
| **Exp 3** | 20-SPN Rebound 回弹与 2 轮具体入站求解（`rebound_analyzer`） | 全部 20 个统一 SPN（含 PRIDE/Joltik/KLEIN/PRINCEv2/QARMAv2） | **20/20** 具体 2 轮入站状态对全部求解并前向核验通过=`True` |
| **Exp 4** | 24×8-bit 真实 S 盒全量 FWHT+Möbius ANF 审计（`sbox_analyzer`） | 全部 24 个工业/学术标准 8-bit S 盒（含 Anubis/SAFER/Tip5） | 8 个达到 `(DU=4, NL=112)`，2 个严格对合（KHAZAD/Anubis），19/24 零不动点 |
| **Exp 5** | CipherDAG 形式化 UNSAT 证明 + 4 格式导出 + MitM/Biclique | 11 跨家族形式化证明 + 8 跨格式导出 + 12 MitM/Biclique（28 预设） | PySAT+Z3 交叉验证=`True`，12/12 MitM/Biclique 核验=`True` |
| **Exp 6** | Wave-2 宽轨迹 MDS + 条件立方 + 物理 DFA/CPA/SIFA + 量子 MAXDEPTH | 12 扩散层 + 3 条件立方 + 3 物理攻击 + 13 量子原语 | 12/12 CP-SAT 4r 最优、Ascon 3r 320/320 坍缩、AES-128 DFA/CPA/SIFA 3/3 恢复、13 原语量子评估=`True` |
| **Exp 7** | Wave-3 哈希多步修改/放牧 + Gohr 神经区分器/6r 密钥恢复 + 流密码代数/AO-CICO | 4 哈希攻击 + 5r/6r SPECK32 MLP + 2 流密码代数 + 7 AO/ZK 原语 | 192 中立比特/16 叶钻石树、SPECK32 5r 准确率 **80.0%** & 6r 密钥排名 **#1**、100% LFSR 恢复=`True` |
| **Exp 8** | Wave-4 TWEAKEY CP-SAT 矩阵 + Lipmaa–Moriai/Wallén + ARX-DL + Feistel 5r 定理 | 9 可调密码 (4r SK vs TK1-3) + 8 ARX 全位扫描 + 65,536 对 Feistel 穷举 | Deoxys 4r `{'SK': 25, 'TK1': 10, 'TK2': 5, 'TK3': 1}` / SKINNY 4r `{'SK': 8, 'TK1': 2, 'TK2': 0, 'TK3': 0}`、XDP+/LAC+ 100% 精确、Feistel 0 命中=`True` |
| **Exp 9** | Wave-5 全 56×S 盒精确 BCT/FBCT/DLCT 与 SPN 比特可分性积分 | 24×8-bit + 32×4-bit 真实 S 盒 + 3 SPN CP-SAT 积分 | AES `DU=4/BCT=6/FBCT=4/DLCT=16`、4-bit 冠军 MIBS/Lilliput `BCT=6/FBCT=4/DLCT=4`、全核验=`True` |
| **Exp 10** | Wave-6 全 14 种 SPN/GFN 截断不可能差分与零相关线性证明 | 8 SPN (CP-SAT INFEASIBLE) + 6 GFN (5 符号 U-Method) | AES 4r/4r、SKINNY 11r/9r、CRAFT 13r/13r、CLEFIA 9r、LBlock/TWINE 14r、WARP 21r 全核验=`True` |
| **Exp 11** | Wave-7 非线性不变量 / CP-SAT 不变子空间 / AES 子空间轨迹 | 32×4b S 盒 + MIDORI-64 16r + PRINTcipher-48 48r + AES-128 3r | 全自动发现并实测验证=`True` |
| **Exp 12** | Wave-8 64r 滑动攻击 / 密钥对称 / 56×S 盒 BCD / 精确 RXDP | 64r Feistel + TEA/DES/PRINCE + 56 S 盒 + SPECK32 RX | 全部穷举对齐与实测确认=`True` |
| **Exp 13** | Wave-9 6 合 1 工作模式/AEAD/哈希实时攻防实验（`/mode-lab`） | CBC 填充预言机 / GCM Forbidden / CBC-MAC / OCB2 / CTR / SHA-256 长度扩展 | 6/6 攻击复现与现代免疫对照全部通过=`True` |
| **Exp 14** | Wave-10 17 维度知识库真实性与时效性自动审计（`kb-audit`）及 15 项新标准原语 | 356 算法 · 1050 文献 · 245 标准 · 691 基准 · 9 项 Wave-10 现场向量 | **17/17 项 0 异常**（2024–2026 前沿文献 318 篇）& 9/9 原语通过=`True` |
| **Exp 15** | Wave-11 FPE 小域实验室（`/fpe-lab`）+ 海绵/特征 p ZK 实验室（`/sponge-lab`）+ 12 维深层审计 & 15 原语 | FPE 4 实验 · Sponge/ZK 4 实验 · 356 算法 · 1050 文献 · 8 组 Wave-11 向量 | FPE **4/4** (3r z=5.55), Sponge **4/4** (Ascon 3r 320/320), **17/17** 0 异常=`True` |
| **Exp 16** | Wave-12 **300 算法里程碑** + 4合1 3GPP 通信/KDF/宽分组实验室（`/telecom-kdf-lab`）+ 12 维全量审计 | Telecom/KDF/Mode 4 实验 · **356** 算法 · **1050** 文献 · 9 组 Wave-12 现场向量 | Telecom/KDF **4/4** (`f9=f63bd72c`, Rijndael256 HD=121, Threefish1024 HD=495), **17/17** 0 异常=`True` |
| **Exp 17** | Wave-13 **1,000 文献里程碑** + 315 算法 + Engine #46 量子深度/Simon Q2/雪崩实验室（`/quantum-lab`）+ 14 维深度审计 | Quantum/SAC 4 实验 · **356** 算法 · **1050** 文献 · **245** 标准 · 7 组 Wave-13 现场向量 | Quantum/SAC **4/4** (Grover 16 原语, Simon Q2=`True`, GOST §A.1.6=`True`), **17/17** 0 异常=`True` |
| **Exp 18** | Wave-14 **330 算法 / 1,020 去重文献** + Engine #47 硬件掩码/故障对策实验室（`/masking-lab`）+ 15 维深度审计 | Masking/Fault 4 实验 · **356** 算法 · **1050** 严格去重文献 · **245** 标准 · 6 组 Wave-14 现场向量 | Masking/Fault **4/4** (ISW-2 512 态穷举, SIFA SEI=`0.5`), **17/17** 0 异常=`True` |
| **Exp 19** | Wave-15 **350 算法里程碑 / 1,050 去重文献** + Engine #48 密钥承诺/XTS/封装实验室（`/committing-lab`）+ 全平台图谱零孤立 & 16 维审计 | Committing/XTS/KW 4 实验 · **356** 算法 · **1050** 严格去重文献 · **245** 标准 · 5 组 Wave-15 现场向量 | AES-GCM 隐形蝾螈=`True` vs CTX/Ascon, KW 篡改拦截 `100/100`, 全图谱孤立=`0`, **17/17** 0 异常=`True` |
| **Exp 20** | Wave-16 **DeepSeek V3/R1 全栈适配** + **24 密码密钥恢复缝合**（`/key-recovery-lab`）+ **ZK 素域求解**（`/zk-algebraic-lab`）+ **Eval-40 消融**（`/eval-bench`）+ 17 维审计 | 24 密码 KR 7 实验 · ZK F_p 4 实验 · Eval-40 40 题 · DeepSeek 6 项协议核验 | KR **7/7** (24 密码), ZK **4/4**, Eval-40 **25.0%→65.0%→100.0%**, DeepSeek 工具压缩 `83→33`, **17/17** 0 异常=`True` |

---

## 实验 1：20-SPN 差分壳与线性壳多轨迹聚类基准（`spn_hull`）

### 1.1 全部 20 个统一 SPN 差分壳聚类（CP-SAT 阻塞解枚举）

| SPN 算法 | 分组 | 轮数 | 活跃 S 盒 | 枚举轨迹数 | 单条最优 `log2(p)` | 差分壳下界 `log2(Σp_i)` | 聚类增益 (bits) | 输入 → 输出差分 | 耗时(s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `present` | 64b | 3r | 4 | 1 | `-8.0` | `-8.0` | **+0.0** | `00000000d00d0000` → `0000020000000200` | 2.1921 |
| `gift` | 64b | 3r | 3 | 1 | `-7.0` | `-7.0` | **+0.0** | `0000000a00000000` → `0000000000200010` | 2.7104 |
| `rectangle` | 64b | 3r | 3 | 1 | `-7.0` | `-7.0` | **+0.0** | `0080000000800000` → `0000002000010000` | 1.9594 |
| `skinny` | 64b | 3r | 5 | 1 | `-10.0` | `-10.0` | **+0.0** | `0000000200000000` → `3610001030003010` | 1.7794 |
| `led` | 64b | 3r | 9 | 1 | `-18.0` | `-18.0` | **+0.0** | `0b0000d000081000` → `fbda45425fe4dc36` | 8.5601 |
| `midori` | 64b | 3r | 7 | 12 | `-14.0` | `-11.830075` | **+2.169925** | `000c00000c004000` → `2202202200000222` | 4.2636 |
| `prince` | 64b | 3r | 7 | 1 | `-14.0` | `-14.0` | **+0.0** | `00000000cc100000` → `4404404400044400` | 3.22 |
| `mantis` | 64b | 3r | 7 | 12 | `-14.0` | `-11.830075` | **+2.169925** | `2000000000200002` → `4044404040040044` | 4.2522 |
| `qarma64` | 64b | 3r | 7 | 2 | `-14.0` | `-13.988773` | **+0.011227** | `0050000570000000` → `0c0f066f00cf0660` | 2.605 |
| `craft` | 64b | 3r | 4 | 12 | `-8.0` | `-5.415037` | **+2.584963** | `0000400000000000` → `0020000002202000` | 4.3603 |
| `noekeon` | 128b | 2r | 4 | 1 | `-8.0` | `-8.0` | **+0.0** | `10000000000000002000000000000000` → `90800080828002826040004034140014` | 6.6835 |
| `serpent` | 128b | 2r | 3 | 1 | `-6.0` | `-6.0` | **+0.0** | `00000000000000120000000000000002` → `00000002008000000800000000000041` | 3.7476 |
| `gift-cofb` | 128b | 2r | 2 | 1 | `-3.415037` | `-3.415037` | **+0.0** | `00002000000020000000000000000000` → `00000000040000000004000000000400` | 3.6359 |
| `photon` | 144b | 2r | 7 | 1 | `-14.0` | `-14.0` | **+0.0** | `00000d000000010000000000000000000000` → `2e7e80cd8570de662014c17081dc908acf80` | 14.1244 |
| `spongent` | 88b | 2r | 2 | 1 | `-4.0` | `-4.0` | **+0.0** | `0000000000009000000000` → `1000000000000000040000` | 2.4244 |
| `klein` | 64b | 3r | 8 | 1 | `-17.0` | `-17.0` | **+0.0** | `0e0e000000000500` → `0e121c0e0e12001c` | 6.9073 |
| `princev2` | 64b | 3r | 7 | 1 | `-14.0` | `-14.0` | **+0.0** | `00000000cc100000` → `4404404400044400` | 5.2113 |
| `qarmav2` | 64b | 3r | 7 | 3 | `-14.0` | `-13.901968` | **+0.098032** | `e000000000a00005` → `306b9030c00e00c7` | 4.1492 |
| `joltik` | 64b | 3r | 9 | 2 | `-18.0` | `-17.678072` | **+0.321928** | `0500002000092000` → `432148c32143eab5` | 7.8004 |
| `pride` | 64b | 3r | 3 | 5 | `-8.0` | `-7.607683` | **+0.392317** | `0000000004000000` → `0e0000000c000000` | 2.8381 |

### 1.2 代表性 SPN 线性壳期望线性势（ELP = Σ c_i^2）聚类

| SPN 算法 | 轮数 | 枚举轨迹数 | 单条最优 `log2|c|` | 线性壳 ELP `log2(Σc_i^2)` | ELP 聚类增益 (bits) | 耗时(s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `present` | 3r | 1 | `-4.0` | `-8.0` | **+0.0** | 3.8854 |
| `gift` | 3r | 1 | `-3.0` | `-6.0` | **+0.0** | 3.2474 |
| `rectangle` | 3r | 1 | `-4.0` | `-8.0` | **+0.0** | 3.2282 |
| `skinny` | 3r | 12 | `-5.0` | `-8.633678` | **+1.366322** | 6.1217 |
| `midori` | 2r | 3 | `-4.0` | `-7.830075` | **+0.169925** | 2.2978 |
| `prince` | 3r | 1 | `-7.0` | `-14.0` | **+0.0** | 5.1709 |
| `princev2` | 3r | 1 | `-7.0` | `-14.0` | **+0.0** | 4.3048 |
| `klein` | 2r | 1 | `-5.0` | `-10.0` | **+0.0** | 2.4897 |
| `led` | 2r | 2 | `-5.0` | `-9.994375` | **+0.005625** | 3.5337 |
| `craft` | 2r | 4 | `-2.0` | `-2.0` | **+2.0** | 1.8941 |
| `pride` | 2r | 1 | `-2.0` | `-4.0` | **+0.0** | 1.6525 |

> **复现单条命令示例**：`symagent spn-hull present --rounds 3 --max-trails 12` / `symagent spn-hull princev2 --rounds 3 --linear`

---

## 实验 2：新鲜随机密钥区分器实测校准与高轮阴性对照（`empirical_verifier`）

### 2.1 8 个 SPN 2 轮最优差分壳：理论界 vs 8,192 组独立新鲜密钥实测

| 算法 | 轮数 | 单轨迹 `log2(p)` | 壳下界 `log2(Σp)` | 命中 / 样本 | 实测 `log2(p̂)` | `z-score` | 双半样本确认 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `present` | 2r | `-4.0` | `-4.0` | 545/8192 | `-3.9099` | `24.163` | ✅ |
| `gift` | 2r | `-3.415037` | `-3.415037` | 780/8192 | `-3.3927` | `29.361` | ✅ |
| `rectangle` | 2r | `-4.0` | `-4.0` | 510/8192 | `-4.0056` | `23.321` | ✅ |
| `skinny` | 2r | `-4.0` | `-2.678072` | 1320/8192 | `-2.6337` | `39.668` | ✅ |
| `midori` | 2r | `-8.0` | `-7.830075` | 36/8192 | `-7.8301` | `6.013` | ✅ |
| `prince` | 2r | `-8.0` | `-8.0` | 29/8192 | `-8.142` | `5.395` | ✅ |
| `princev2` | 2r | `-8.0` | `-8.0` | 29/8192 | `-8.142` | `5.395` | ✅ |
| `klein` | 2r | `-10.0` | `-10.0` | 6/8192 | `-10.415` | `2.45` | ✅ |

### 2.2 高轮随机性阴性对照（验证 0 假阳性）

| 算法 | 轮数 | 样本量 | 命中数 | `z-score` | 阴性对照洁净 |
| --- | ---: | ---: | ---: | ---: | :---: |
| `present` | 10r | 2048 | 0 | `-0.0` | ✅ 0 误报 |
| `skinny` | 12r | 2048 | 0 | `-0.0` | ✅ 0 误报 |
| `princev2` | 8r | 2048 | 0 | `-0.0` | ✅ 0 误报 |

### 2.3 回旋镖四元组与差分-线性新鲜密钥实测

| 类型 | 算法 | 轮数 | 输入 → 输出 | 样本量 | 命中 / 相关性 | 显著性 / 双半样本确认 |
| --- | --- | ---: | --- | ---: | ---: | :---: |
| Boomerang | `present` | 2r | `0xf` → `0x1` | 2048 | 517 (`2^-1.986`, 半批 231/286) | ✅ 双半确认 |
| Boomerang | `skinny` | 2r | `0x1` → `0x1` | 2048 | 2048 (`2^0.0`, 半批 1024/1024) | ✅ 双半确认 |
| Boomerang | `gift` | 2r | `0xf` → `0x1` | 2048 | 540 (`2^-1.9232`, 半批 285/255) | ✅ 双半确认 |
| Boomerang | `speck32` | 4r | `0x400000` → `0x400000` | 2048 | 274 (`2^-2.902`, 半批 128/146) | ✅ 双半确认 |
| Diff-Linear | `speck32` | 3r | `0x400000` → `0x1` | 4096 | `c=0.975098` (`2^-0.0364`) | `z=62.406` (✅) |
| Diff-Linear | `present` | 2r | `0xf` → `0x1` | 4096 | `c=0.022461` (`2^-5.4764`) | `z=1.438` (弱信号) |
| Diff-Linear | `skinny` | 2r | `0x1` → `0x1` | 4096 | `c=1.0` (`2^0.0`) | `z=64.0` (✅) |

> **复现单条命令示例**：`symagent empirical-verify present --mode diff --rounds 2 --in-diff 0x7000000000000000 --out-diff 0x1000100010001000 --samples 8192`

---

## 实验 3：全部 20 个统一 SPN 2 轮 Rebound 入站求解与出站自由度矩阵（`rebound_analyzer`）

| SPN 算法 | 分组 | 总轮数 (2b+2in+2f) | 入站 DoF (bits) | 出站概率 `log2` | 估算时间 `log2` | 估算存储 `log2` | 自由度充足 | 2 轮具体入站对验证 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `present` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `gift` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `rectangle` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `skinny` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `led` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `midori` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `prince` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `mantis` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `qarma64` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `craft` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `noekeon` | 128b | 6r | `112.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `serpent` | 128b | 6r | `112.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `gift-cofb` | 128b | 6r | `112.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `photon` | 144b | 6r | `120.0` | `-40.0` | `40.0` | `24.0` | ✅ | ✅ Verified |
| `spongent` | 88b | 6r | `72.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `klein` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `princev2` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `qarmav2` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `joltik` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |
| `pride` | 64b | 6r | `48.0` | `-24.0` | `24.0` | `16.0` | ✅ | ✅ Verified |

> **复现单条命令示例**：`symagent rebound skinny --inbound 2 --out-fwd 2 --out-bwd 2`

---

## 实验 4：24 个真实 8-bit S 盒全量密码学指标矩阵（`sbox_analyzer`）

| 8-bit S 盒 | `slug` | DU | NL | L | DBN/LBN | 代数次数 (`min..max`) | 不动点 / 反对点 | 对合 | 置换圈数 |
| --- | --- | ---: | ---: | ---: | :---: | :---: | :---: | :---: | ---: |
| AES / Grøstl / SNOW-3G S1 (Rijndael) | `aes` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 0 | 否 | 5 |
| SM4 (GB/T 32907-2016) | `sm4` | `4` | `112` | `32` | 2/2 | `7..7` | 1 / 0 | 否 | 9 |
| ARIA S1 (RFC 5794) | `aria_s1` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 0 | 否 | 5 |
| ARIA S2 (RFC 5794) | `aria_s2` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 1 | 否 | 7 |
| ARIA X1 = S1^{-1} | `aria_x1` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 0 | 否 | 5 |
| ARIA X2 = S2^{-1} | `aria_x2` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 1 | 否 | 7 |
| Kuznyechik Pi (GOST R 34.12-2015) | `kuznyechik` | `8` | `100` | `56` | 2/2 | `7..7` | 0 / 0 | 否 | 2 |
| Bel-T H (STB 34.101.31) | `belt` | `8` | `102` | `52` | 2/2 | `7..7` | 0 / 0 | 否 | 4 |
| Whirlpool S-box (ISO/IEC 10118-3) | `whirlpool` | `8` | `100` | `56` | 2/2 | `7..7` | 0 / 2 | 否 | 12 |
| Streebog Pi (GOST R 34.11-2012) | `streebog` | `8` | `100` | `56` | 2/2 | `7..7` | 0 / 0 | 否 | 2 |
| SNOW 3G S2 Dickson g_49 (3GPP TS 35.216) | `snow3g_s2` | `8` | `96` | `64` | 2/2 | `5..5` | 0 / 1 | 否 | 4 |
| ZUC S0 (GB/T 33133) | `zuc_s0` | `8` | `96` | `64` | 2/2 | `5..5` | 0 / 1 | 否 | 2 |
| ZUC S1 (GB/T 33133) | `zuc_s1` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 0 | 否 | 5 |
| CLEFIA S0 (RFC 6114) | `clefia_s0` | `10` | `100` | `56` | 3/3 | `6..6` | 0 / 2 | 否 | 6 |
| CLEFIA S1 (RFC 6114) | `clefia_s1` | `4` | `112` | `32` | 2/2 | `7..7` | 0 / 1 | 否 | 1 |
| SKINNY-128 / Romulus 8-bit S-box | `skinny8` | `64` | `64` | `128` | 2/2 | `2..6` | 1 / 0 | 否 | 12 |
| KHAZAD Involutive P/Q 8-bit S-box (NESSIE) | `khazad` | `8` | `96` | `64` | 2/2 | `7..7` | 0 / 0 | ✅ | 128 |
| Skipjack F-table 8-bit S-box (FIPS 185) | `skipjack` | `12` | `100` | `56` | 2/2 | `6..7` | 0 / 0 | 否 | 5 |
| Monolith-64 Bars 8-bit S-box (ToSC 2024) | `monolith8` | `112` | `32` | `192` | 2/2 | `3..3` | 2 / 2 | 否 | 36 |
| RC2 PITABLE 8-bit S-box (RFC 2268) | `rc2_pi` | `12` | `94` | `68` | 2/2 | `7..7` | 0 / 1 | 否 | 3 |
| MD2 Pi-Table 8-bit S-box (RFC 1319) | `md2_pi` | `10` | `90` | `76` | 2/2 | `7..7` | 0 / 0 | 否 | 6 |
| Anubis Involutive P/Q 8-bit S-box (NESSIE) | `anubis` | `8` | `96` | `64` | 2/2 | `7..7` | 0 / 0 | ✅ | 128 |
| SAFER K-64 45^x mod 257 8-bit S-box (FSE 1993) | `safer_exp` | `128` | `82` | `92` | 2/2 | `6..7` | 3 / 4 | 否 | 7 |
| Tip5 (x+1)^3-1 mod 257 8-bit S-box (ePrint 2023/107) | `tip5` | `256` | `80` | `96` | 2/2 | `7..7` | 2 / 2 | 否 | 15 |

> **复现单条命令示例**：`symagent audit-sboxes-8bit`

---

## 实验 5：CipherDAG 形式化 UNSAT 证明、4 格式导出与 MitM/Biclique 基准

### 5.1 跨家族 CipherDAG 形式化不可能差分与零相关证明（CP-SAT）

| CipherDAG 预设 | 轮数 | 不可能差分状态 | 严格 UNSAT 证明 | 耗时(s) | 零相关线性状态 | 严格 UNSAT 证明 | 耗时(s) |
| --- | ---: | --- | :---: | ---: | --- | :---: | ---: |
| `present` | 1r | `impossible` | ✅ UNSAT | 0.1064 | `zero_correlation` | ✅ UNSAT | 0.1421 |
| `gift` | 1r | `impossible` | ✅ UNSAT | 0.1002 | `zero_correlation` | ✅ UNSAT | 0.1362 |
| `skinny` | 1r | `impossible` | ✅ UNSAT | 0.0985 | `zero_correlation` | ✅ UNSAT | 0.155 |
| `princev2` | 1r | `impossible` | ✅ UNSAT | 0.1086 | `zero_correlation` | ✅ UNSAT | 0.157 |
| `klein` | 1r | `impossible` | ✅ UNSAT | 0.1142 | `zero_correlation` | ✅ UNSAT | 0.1548 |
| `speck32` | 1r | `impossible` | ✅ UNSAT | 0.003 | `zero_correlation` | ✅ UNSAT | 0.0051 |
| `simon32` | 1r | `impossible` | ✅ UNSAT | 0.0022 | `zero_correlation` | ✅ UNSAT | 0.0107 |
| `simeck32` | 1r | `impossible` | ✅ UNSAT | 0.0019 | `zero_correlation` | ✅ UNSAT | 0.0033 |
| `tea` | 1r | `impossible` | ✅ UNSAT | 0.0053 | `zero_correlation` | ✅ UNSAT | 0.0095 |
| `lblock-feistel` | 1r | `impossible` | ✅ UNSAT | 0.0252 | `zero_correlation` | ✅ UNSAT | 0.0368 |
| `twine-feistel` | 1r | `impossible` | ✅ UNSAT | 0.0266 | `zero_correlation` | ✅ UNSAT | 0.0419 |

### 5.2 4 格式跨求解器形式化导出与 PySAT / Z3 实时交叉验证

| CipherDAG 预设 | 轮数 | CNF 变量 / 子句 | PySAT 验算 | SMT2 断言 | Z3 验算 | CPLEX LP 约束 | MiniZinc 约束 | 全部通过 |
| --- | ---: | ---: | :---: | ---: | :---: | ---: | ---: | :---: |
| `present` | 2r | 384 / 1729 | `True` | 100 | `True` | 1665 | 162 | ✅ |
| `princev2` | 2r | 512 / 2977 | `True` | 100 | `True` | 2145 | 162 | ✅ |
| `klein` | 2r | 864 / 4129 | `True` | 100 | `True` | 1889 | 162 | ✅ |
| `speck32` | 2r | 192 / 569 | `True` | 13 | `True` | 251 | 13 | ✅ |
| `simon32` | 2r | 256 / 545 | `True` | 13 | `True` | 289 | 13 | ✅ |
| `simeck32` | 2r | 224 / 481 | `True` | 11 | `True` | 257 | 11 | ✅ |
| `tea` | 2r | 448 / 1383 | `True` | 13 | `True` | 507 | 137 | ✅ |
| `lblock-feistel` | 2r | 160 / 529 | `True` | 31 | `True` | 401 | 15 | ✅ |

### 5.3 12 个跨范式 CipherDAG 预设的 MitM 与 Biclique 复杂度对照

| CipherDAG 预设 | 轮数 | 分组/密钥 | DAG 节点 | MitM 时间 `log2` | MitM 存储 `log2` | 匹配位数 | MitM 加速 (bits) | Biclique 时间 `log2` | Biclique 加速 (bits) |
| --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `present` | 3r | 64b / 128b | 8 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `gift` | 3r | 64b / 128b | 8 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `skinny` | 3r | 64b / 128b | 8 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `princev2` | 3r | 64b / 128b | 8 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `klein` | 3r | 64b / 80b | 8 | `2^55.585` | `2^26.0` | 26 | **+24.415** | `2^79.0444` | +0.9556 |
| `qarmav2` | 3r | 64b / 128b | 8 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `speck32` | 4r | 32b / 64b | 20 | `2^44.585` | `2^21.0` | 21 | **+19.415** | `2^63.0875` | +0.9125 |
| `simon32` | 4r | 32b / 64b | 24 | `2^44.585` | `2^21.0` | 21 | **+19.415** | `2^63.0875` | +0.9125 |
| `simeck32` | 4r | 32b / 64b | 20 | `2^44.585` | `2^21.0` | 21 | **+19.415** | `2^63.0875` | +0.9125 |
| `tea` | 4r | 64b / 128b | 20 | `2^87.585` | `2^42.0` | 42 | **+40.415** | `2^127.0112` | +0.9888 |
| `lblock-feistel` | 4r | 32b / 80b | 16 | `2^55.585` | `2^26.0` | 26 | **+24.415** | `2^79.0444` | +0.9556 |
| `twine-feistel` | 4r | 32b / 80b | 16 | `2^55.585` | `2^26.0` | 26 | **+24.415** | `2^79.0444` | +0.9556 |

> **复现单条命令示例**：`symagent dag-prove simon32 --mode impossible --rounds 1` / `symagent export-model princev2 --rounds 2` / `symagent mitm-dag speck32 --rounds 4 --key-bits 64`

---

## 实验 6：Wave-2 宽轨迹 MDS、条件立方、物理 DFA/CPA/SIFA 与后量子 MAXDEPTH 基准

### 6.1 全部 12 种对称密码扩散层 GF(2^m) MDS 与 4 轮 CP-SAT 宽轨迹最优下界（`wide_trail`）

| 扩散层 | 有限域 | DBN / LBN | MDS 完备 | 对合 | 4 轮最小活跃 S 盒 | 逐轮分布 | CP-SAT 证明 |
| --- | --- | :---: | :---: | :---: | ---: | --- | :---: |
| AES MixColumns (4×4 GF(2^8) Circulant MDS) | `GF(2^8) / 0x11b` | `5/5` | ✅ MDS | 否 | **25** | `[6, 4, 6, 9]` | ✅ OPTIMAL |
| LED MixColumnsSerial (4×4 GF(2^4) MDS) | `GF(2^4) / 0x13` | `5/5` | ✅ MDS | 否 | **25** | `[12, 8, 2, 3]` | ✅ OPTIMAL |
| KLEIN MixNibbles (4×4 GF(2^8) AES-MDS on 2 half-states) | `GF(2^8) / 0x11b` | `5/5` | ✅ MDS | 否 | **25** | `[12, 8, 2, 3]` | ✅ OPTIMAL |
| Anubis Theta (4×4 GF(2^8) Hadamard Involutive MDS) | `GF(2^8) / 0x11d` | `5/5` | ✅ MDS | ✅ | **25** | `[12, 3, 2, 8]` | ✅ OPTIMAL |
| MIDORI / MANTIS / CRAFT MixColumn (4×4 Binary Involutive) | `GF(2)` | `4/4` | 否 | ✅ | **16** | `[3, 1, 3, 9]` | ✅ OPTIMAL |
| PRINCE / PRINCEv2 M0/M1 Matrix (4×4 Binary Involutive) | `GF(2)` | `4/4` | 否 | ✅ | **16** | `[3, 1, 3, 9]` | ✅ OPTIMAL |
| SKINNY / Romulus MixColumns (4×4 Lightweight Binary) | `GF(2)` | `2/2` | 否 | 否 | **4** | `[1, 1, 1, 1]` | ✅ OPTIMAL |
| PHOTON-144 MixColumnsSerial (6×6 GF(2^4) MDS) | `GF(2^4) / 0x13` | `7/7` | ✅ MDS | 否 | **49** | `[30, 12, 2, 5]` | ✅ OPTIMAL |
| Grøstl MixBytes (8×8 GF(2^8) Circulant MDS) | `GF(2^8) / 0x11b` | `9/9` | ✅ MDS | 否 | **81** | `[56, 16, 2, 7]` | ✅ OPTIMAL |
| Whirlpool MixRows (8×8 GF(2^8) Circulant MDS) | `GF(2^8) / 0x11d` | `9/9` | ✅ MDS | 否 | **81** | `[49, 14, 4, 14]` | ✅ OPTIMAL |
| KHAZAD Theta (8×8 GF(2^8) Hadamard Involutive MDS) | `GF(2^8) / 0x11d` | `9/9` | ✅ MDS | ✅ | **81** | `[8, 1, 8, 64]` | ✅ OPTIMAL |
| ARIA Diffusion Layer A (16×16 Binary Involutive) | `GF(2)` | `8/8` | 否 | ✅ | **16** | `2×BN (16×16 整层)` | ✅ OPTIMAL |

### 6.2 条件立方次数坍缩与物理密码分析实测（`conditional_cube` & `fault_sidechannel`）

| 实验项 | 目标算法 | 核心实测结果 | 独立核验 |
| --- | --- | --- | :---: |
| Ascon 3r 条件立方 (`dim=4`) | `ascon` | 条件化平均平衡 **320.0/320** vs 朴素 `283.25/320`（全密钥 320/320 零和） | ✅ |
| Ascon 4r 条件立方 (`dim=5`) | `ascon` | 条件化平均平衡 **287.83/320** vs 朴素 `166.08/320`（增益 **+121.75 bits**） | ✅ |
| Trivium 288r 立方超多项式 | `trivium` | BLR 线性检验 `12/12`，恢复 `0` 个线性密钥位，新鲜密钥复核 `8/8` | ✅ |
| AES-128 Piret–Quisquater DFA | `aes` | 第 9 轮 MixColumns 注入 `8` 故障，每列候选 `[1, 1, 1, 1]`，精确还原主密钥 `1e5180f383a5dcf31ae239e5999f8e6b` | ✅ |
| AES-128 汉明重量 CPA (`σ=1.2`) | `aes` | `120` 条含噪曲线精确恢复 **16/16** 字节（平均相关系数 `|r|=0.7803`） | ✅ |
| AES SIFA (CHES 2018 SEI) | `aes` | `256` 条无效故障密文以 `SEI=0.5`（次优 `0.0396`）精确恢复密钥字节 `0x3c` | ✅ |

### 6.3 全部 13 种对称原语后量子 Grover + NIST MAXDEPTH 评估（`quantum_analyzer`）

| 原语 | NIST PQ 等级 | 单机量子比特 | 无约束 T-门 | 无约束 DW | `MAXDEPTH=2^40` T-门 | `MAXDEPTH=2^64` T-门 | `MAXDEPTH=2^40` DW |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **AES-128** | Cat-1 | 3328 | `2^81.38` | `2^83.26` | `2^112.94` | `2^88.94` | `2^114.82` |
| **AES-192** | Cat-3 | 3968 | `2^113.65` | `2^115.51` | `2^177.2` | `2^153.2` | `2^179.07` |
| **AES-256** | Cat-5 | 7008 | `2^146.45` | `2^148.4` | `2^242.08` | `2^218.08` | `2^244.03` |
| **SM4-128** | Cat-1 | 2816 | `2^81.06` | `2^83.7` | `2^113.3` | `2^89.3` | `2^115.93` |
| **ChaCha20-256** | Cat-5 | 2048 | `2^146.14` | `2^148.43` | `2^243.58` | `2^219.58` | `2^245.87` |
| **Ascon-128** | Cat-1 | 1920 | `2^80.37` | `2^81.95` | `2^111.41` | `2^87.41` | `2^112.99` |
| **PRESENT-80** | Cat-0 | 1024 | `2^55.41` | `2^57.61` | `2^63.02` | `2^55.41` | `2^65.21` |
| **PRESENT-128** | Cat-1 | 1920 | `2^80.07` | `2^82.51` | `2^111.68` | `2^87.68` | `2^114.12` |
| **GIFT-128** | Cat-1 | 1792 | `2^80.78` | `2^82.78` | `2^112.75` | `2^88.75` | `2^114.75` |
| **SKINNY-128-128** | Cat-1 | 2048 | `2^80.65` | `2^82.97` | `2^112.62` | `2^88.62` | `2^114.95` |
| **Saturnin-256** | Cat-5 | 5120 | `2^145.56` | `2^147.88` | `2^241.12` | `2^217.12` | `2^243.44` |
| **SHA-256** | Cat-5 | 2402 | `2^145.98` | `2^151.37` | `2^246.13` | `2^222.13` | `2^251.52` |
| **SHA3-256** | Cat-5 | 3200 | `2^146.69` | `2^146.88` | `2^241.92` | `2^217.92` | `2^242.12` |

> **复现单条命令示例**：`symagent wide-trail` / `symagent cond-cube ascon --rounds 3` / `symagent dfa-cpa --mode suite` / `symagent quantum-eval --mode portfolio`

---

## 实验 7：Wave-3 哈希多步修改/放牧、Gohr 神经区分器密钥恢复与流密码代数/AO-CICO 基准

### 7.1 哈希碰撞工程、神经密码分析与流密码代数实测（`hash_collision_engine` / `neural_distinguisher` / `algebraic_stream_ao`）

| 实验项 | 目标算法 | 核心实测指标 | 独立核验 |
| --- | --- | --- | :---: |
| Wang MD4 有符号 NAF 与第 2 轮多步修改 | `md4` | 单步修改 `128/128`，第 2 轮第 16 步多步修改 `128/128` 且前 15 步保持 `128/128` | ✅ |
| Biham–Chen SHA-256 中立比特检测 | `sha256` | 锁定前 `10` 步条件下检出 **192** 个严格中立消息比特 | ✅ |
| Kelsey–Schneier 定长可扩展消息第二原像 | `sha256-16b` | `k=5` 构造定长碰撞块，等长二原像摘要 `5dae` 逐比特一致（实测加速 **13.44×**） | ✅ |
| Kelsey–Kohno 16 叶 Nostradamus 钻石树放牧 | `sha256-16b` | `16` 叶完整二叉树构建完成，在线前缀放牧精确命中承诺根 `6f7e`（加速 **6.85×**） | ✅ |
| Gohr 纯 Python MLP 5r SPECK32 区分与 6r 密钥恢复 | `speck32` | 新鲜密钥测试集准确率 **80.00%** (`z=16.97`)，16r 阴性对照 `47.4%`，6r 末轮子密钥贝叶斯排名 **#1** | ✅ |
| Courtois–Meier LFSR 代数免疫度与初态恢复 | `lfsr-16` | 精确求得 4-var 滤波器 `AI=1` 与 Geffe `AI=2`，线性化 100% 恢复 16-bit 初态 `0xa872` | ✅ |
| Meier–Staffelbach 迭代 LLR 快速相关译码 | `lfsr-15` | 15% 信道噪声下经 `2535` 条权重 3 校验方程将错误由 `77` 降至 `0` 并精确恢复初态 | ✅ |

### 7.2 全部 7 种算术友好（AO/ZK）原语 FreeLunch / Gröbner / Graeffe-NTT 代数评估（Macaulay 秩 `6/6`，F_10007 CICO 实测根数 `[3244, 6684]`）

| AO/ZK 原语 | 域位宽 | 变量数 `n` | `d_reg` | Macaulay/Gröbner 时间 `log2` | 单变量代数次数 `log2` | Graeffe/NTT 时间 `log2` | 满足 128-bit 安全 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **Poseidon-128 (t=3, RF=8, RP=57, alpha=5)** | 255b | 65 | 35 | `2^252.13` | `2^150.93` | `2^158.17` | ✅ |
| **Poseidon2-128 (t=4, RF=8, RP=56, alpha=5)** | 255b | 64 | 34 | `2^246.18` | `2^148.6` | `2^155.82` | ✅ |
| **Rescue-Prime-128 (t=3, R=14, alpha=5 & 1/5)** | 255b | 42 | 28 | `2^181.33` | `2^255.0` | `2^262.99` | ✅ |
| **Anemoi-128 (t=4, R=14, Flystel alpha=5 & 1/5)** | 255b | 28 | 26 | `2^142.42` | `2^255.0` | `2^262.99` | ✅ |
| **Griffin-128 (t=3, R=12, alpha=5 & 1/5)** | 255b | 36 | 27 | `2^164.95` | `2^255.0` | `2^262.99` | ✅ |
| **GMiMC-erf-128 (t=4, R=126, alpha=5)** | 255b | 64 | 38 | `2^262.59` | `2^255.0` | `2^262.99` | ✅ |
| **PASTA-3-128 (t=128, R=3, FHE Multivariate)** | 64b | 128 | 24 | `2^258.66` | 仅多变量 (`t=128`) | 仅多变量 (`t=128`) | ✅ |

> **复现单条命令示例**：`symagent hash-collision --mode suite` / `symagent neural-dist speck32 --rounds 5` / `symagent alg-ao --mode all`

---

## 实验 8：Wave-4 9 密码 TWEAKEY CP-SAT 矩阵、Lipmaa–Moriai/Wallén 模加证明与 ARX-DL 扫描

### 8.1 全部 9 种可调分组密码 4 轮 SK vs TK1/TK2/TK3 活跃 S 盒最紧 CP-SAT 下界（`tweakey_analyzer`）

| 可调分组密码 | 分组/单元 | SK | TK1 | TK2 | TK3 | 权威对照文献 | CP-SAT 核验 |
| --- | :---: | ---: | ---: | ---: | ---: | --- | :---: |
| **Deoxys-BC (256 / 384)** (`deoxys`) | 128b/8b | **25** | 10 | 5 | 1 | Jean-Nikolic-Peyrin ASIACRYPT 2014 / Cid et al. ToSC 2017 | ✅ OPTIMAL |
| **SKINNY-64/128 (TK1 / TK2 / TK3)** (`skinny`) | 128b/8b | **8** | 2 | 0 | 0 | Beierle et al. CRYPTO 2016 Table 6 | ✅ OPTIMAL |
| **Joltik-BC (64-128 / 64-192)** (`joltik`) | 64b/4b | **25** | 10 | 5 | 1 | Jean-Nikolic-Peyrin CAESAR Joltik-BC (TWEAKEY) | ✅ OPTIMAL |
| **KIASU-BC (AES + 64-bit Top-2-Row Tweak)** (`kiasu`) | 128b/8b | **25** | 8 | - | - | Jean-Nikolic-Peyrin CAESAR KIASU-BC / Dobraunig et al. INDOCRYPT 2016 | ✅ OPTIMAL |
| **MANTIS (64-bit Low-Latency Tweakable)** (`mantis`) | 64b/4b | **16** | 6 | 3 | - | Beierle et al. CRYPTO 2016 (MANTIS) | ✅ OPTIMAL |
| **QARMA-64 (Reflective Tweakable Block Cipher)** (`qarma64`) | 64b/4b | **16** | 5 | 2 | - | Avanzi IACR ToSC 2017 (QARMA-64) | ✅ OPTIMAL |
| **QARMAv2-64 (Dual-Tweak Reflective TBC)** (`qarmav2`) | 64b/4b | **16** | 6 | 2 | - | Avanzi et al. IACR ToSC 2023 (QARMAv2) | ✅ OPTIMAL |
| **CRAFT (Involutive Tweakable Block Cipher)** (`craft`) | 64b/4b | **6** | 3 | 2 | - | Beierle et al. IACR ToSC 2019 (CRAFT) | ✅ OPTIMAL |
| **ForkSkinny (Forked SKINNY TBC Branch)** (`forkskinny`) | 128b/8b | **8** | 2 | 0 | 0 | Andreeva et al. ASIACRYPT 2019 (ForkAE / ForkSkinny) | ✅ OPTIMAL |

### 8.2 Lipmaa–Moriai XDP+ (`48/48`) / Wallén LAC+ (`48/48`) / 5r 双射 Feistel 穷举 (`0/65536`) 与 8 算法 ARX-DL 全位扫描

| ARX 算法 | 轮数 | 输入差分 | 最强偏置输出位 | 实测相关性 | `z-score` | 双半确认偏置位数 | 状态 |
| --- | ---: | --- | ---: | ---: | ---: | :---: | :---: |
| `speck32` | 4r | `0x400000` | bit `#17` | `-0.9326` | `42.21` | 19/32 | ✅ |
| `simon32` | 5r | `0x1` | bit `#0` | `+1.0000` | `45.25` | 22/32 | ✅ |
| `simeck32` | 5r | `0x1` | bit `#3` | `-1.0000` | `45.25` | 22/32 | ✅ |
| `alzette` | 2r | `0x8000000000000000` | bit `#0` | `+1.0000` | `45.25` | 62/64 | ✅ |
| `tea` | 2r | `0x8000000000000000` | bit `#0` | `+1.0000` | `45.25` | 52/64 | ✅ |
| `xtea` | 2r | `0x8000000000000000` | bit `#0` | `+1.0000` | `45.25` | 51/64 | ✅ |
| `chaskey` | 2r | `0x800000000000000000000000` | bit `#14` | `+1.0000` | `45.25` | 94/128 | ✅ |
| `chacha20` | 2r | `0x80000000` | bit `#14` | `+0.3965` | `17.94` | 25/128 | ✅ |

> **复现单条命令示例**：`symagent tweakey --rounds 4` / `symagent arx-dl --samples 2048`

---

## 实验 9：Wave-5 全 56 个真实 S 盒精确 BCT / FBCT / DLCT 连通表与 SPN 比特级可分性证明

### 9.1 关键理论对照（快速桶归约与 FWHT(DDT) 恒等式经 4-bit 穷举 100% 校验，总耗时 `2.9709s`）

- **AES / SM4 / ARIA / CLEFIA-S1 / ZUC-S1 8-bit 逆元族理论精确命中**：`DU=4, BCT=6 (EUROCRYPT'18), FBCT=4 (ToSC'20), DLCT=16 (EUROCRYPT'19)` (`matches=True`)。
- **30 个真实 4-bit S 盒回旋镖最优冠军**：`MIBS` 唯一达成 4-bit 理论最优 `BCT=6 / FBCT=4 / DLCT=4`。

| 4-bit / 8-bit 代表 S 盒 | 位宽 | DU | BCT 均匀度 β | FBCT (Feistel) | DLCT 均匀度 | 最大 `|DL corr|` | 阶梯开关 (BCT=2^n) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **AES / Grøstl / SNOW-3G S1 (Rijndael)** (`aes`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **SM4 (GB/T 32907-2016)** (`sm4`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **ARIA S1 (RFC 5794)** (`aria_s1`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **ARIA S2 (RFC 5794)** (`aria_s2`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **ARIA X1 = S1^{-1}** (`aria_x1`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **ARIA X2 = S2^{-1}** (`aria_x2`) | 8b | 4 | **6** | 4 | 16 | `0.1250` | 0 |
| **Kuznyechik Pi (GOST R 34.12-2015)** (`kuznyechik`) | 8b | 8 | **16** | 16 | 48 | `0.3750` | 0 |
| **Bel-T H (STB 34.101.31)** (`belt`) | 8b | 8 | **20** | 36 | 44 | `0.3438` | 0 |
| **Whirlpool S-box (ISO/IEC 10118-3)** (`whirlpool`) | 8b | 8 | **18** | 12 | 48 | `0.3750` | 0 |
| **Streebog Pi (GOST R 34.11-2012)** (`streebog`) | 8b | 8 | **16** | 16 | 48 | `0.3750` | 0 |
| **CRAFT Involutive (4-bit)** (`craft`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |
| **GIFT (4-bit)** (`gift`) | 4b | 6 | **16** | 8 | 8 | `1.0000` | 1 |
| **Joltik-BC / Piccolo (4-bit)** (`joltik`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |
| **KLEIN Involutive (4-bit)** (`klein`) | 4b | 4 | **10** | 4 | 4 | `0.5000` | 0 |
| **LED (4-bit)** (`led`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |
| **Lilliput EGFN Optimal BCT=6 (4-bit)** (`lilliput`) | 4b | 4 | **6** | 4 | 4 | `0.5000` | 0 |
| **MANTIS Involutive Sb0 (4-bit)** (`mantis`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |
| **MIBS-64/80 Optimal (4-bit)** (`mibs`) | 4b | 4 | **6** | 4 | 4 | `0.5000` | 0 |
| **MIDORI Sb0 (4-bit)** (`midori`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |
| **NOEKEON Gamma (4-bit)** (`noekeon`) | 4b | 4 | **16** | 8 | 8 | `1.0000` | 2 |

### 9.2 比特级可分性（Bit-Based Division Property）CP-SAT 积分平衡位证明

| SPN 算法 | 证明轮数 | 活跃输入位 | 探测输出位 | 证明平衡位 | 状态 | 耗时(s) |
| --- | ---: | ---: | ---: | ---: | :---: | ---: |
| `present` | 4r | 60 | 6 | **6** | `optimal` | 2.452 |
| `gift` | 4r | 60 | 6 | **6** | `optimal` | 1.937 |
| `rectangle` | 4r | 60 | 6 | **6** | `optimal` | 2.298 |

> **复现单条命令示例**：`symagent connectivity --division`

---

## 实验 10：Wave-6 全 14 种 SPN/GFN 截断不可能差分与零相关线性形式化证明

### 10.1 SPN / 可调分组密码 CP-SAT 不可行性证明（`INFEASIBLE` + 阳性对照 `FEASIBLE`，总耗时 `9.5375s`）

| SPN 算法 | 不可能差分 (ID) 证明轮数 | ID 见证 (in → out) | 零相关线性 (ZC) 证明轮数 | ZC 见证 (in → out) | 权威对照 |
| --- | ---: | :---: | ---: | :---: | --- |
| **AES-128** (`aes`) | **4r** | `[0]→[0]` | **4r** | `[0]→[0]` | Biham-Keller 2000 (4r ID) / Bogdanov-Rijmen 2011 (4r ZC) |
| **LED-64** (`led`) | **4r** | `[0]→[0]` | **4r** | `[0]→[0]` | Guo et al. CHES 2011 (4r MDS ID/ZC) |
| **Anubis-128** (`anubis`) | **4r** | `[0]→[0]` | **4r** | `[0]→[0]` | Barreto-Rijmen NESSIE 2000 (4r Involutive MDS ID/ZC) |
| **Joltik-BC-64** (`joltik`) | **4r** | `[0]→[0]` | **4r** | `[0]→[0]` | Jean-Nikolic-Peyrin 2014 (4r SK MDS ID/ZC) |
| **SKINNY-64/128** (`skinny`) | **11r** | `[0]→[8]` | **9r** | `[0]→[0]` | Beierle et al. CRYPTO 2016 / Abdelkhalek ToSC 2017 (11r ID / 9r ZC) |
| **MIDORI-64** (`midori`) | **6r** | `[0]→[0]` | **6r** | `[0]→[0]` | Banik et al. ASIACRYPT 2015 / Chen-Wang 2016 (6r ID / 6r ZC) |
| **CRAFT-64** (`craft`) | **13r** | `[8]→[8]` | **13r** | `[4]→[4]` | Beierle et al. ToSC 2019 (13r SK ID / ZC) |
| **QARMA-64 (Forward)** (`qarma64`) | **6r** | `[0]→[0]` | **6r** | `[0]→[0]` | Avanzi ToSC 2017 (6r Almost-MDS ID/ZC) |

### 10.2 Feistel / GFN 5 符号 U-Method 自动发现最大不可能差分轮数

| GFN 架构 | 分支数 | 自动求证最大 ID 轮数 | 最深轮不可能对数 | 相遇轮 / 矛盾分支 | 权威对照 |
| --- | ---: | ---: | ---: | :---: | --- |
| **2-Branch Bijective Feistel** (`feistel-bijective`) | 2 | **5r** | 1 | `r=1, branch #1` | Knudsen 1998 (5r Impossible Differential) |
| **CLEFIA (4-Word Type-2 GFN)** (`clefia`) | 4 | **9r** | 2 | `r=3, branch #2` | Tsunoo et al. FSE 2008 (9r Impossible Differential) |
| **LBlock (16-Nibble Feistel)** (`lblock`) | 16 | **14r** | 64 | `r=7, branch #6` | Wu-Zhang ACNS 2011 (14r Impossible Differential) |
| **TWINE (16-Nibble Type-2 GFN)** (`twine`) | 16 | **14r** | 64 | `r=6, branch #8` | Suzaki et al. SAC 2012 (14r Impossible Differential) |
| **Lilliput (16-Nibble EGFN)** (`lilliput`) | 16 | **8r** | 24 | `r=3, branch #1` | 8r single-branch U-Method (13r multi-branch cancellation, Yang-Hu-Sun-Song 2017) |
| **WARP-128 (32-Nibble Type-2 GFN)** (`warp`) | 32 | **21r** | 2 | `r=9, branch #30` | Banik et al. SAC 2020 (21r Impossible Differential) |

> **复现单条命令示例**：`symagent impossible-zc`

## 实验 11：Wave-7 自动化非线性不变量（MIDORI-64 16r）、CP-SAT 不变子空间（PRINTcipher-48 48r）与 AES-128 子空间轨迹证明

- **全 32×4-bit S 盒 65 子空间陪集 & 二次非线性不变量穷举**：检出 **12/32** 个含二次非线性不变量（含 MIDORI/MANTIS/CRAFT/PRINCE/SKINNY/QARMA），**9/32** 个含 dim≥2 仿射陪集转移。
- **MIDORI-64 全 16 轮二次非线性不变量（Todo–Leander–Sasaki EUROCRYPT 2016）**：自动发现 `g=0x6696`（deg=2, `|LS(g)|=4` → **$2^{64}$ 弱密钥类**），现场实测全 16 轮弱密钥 `Pr=1.0` (500/500) vs 随机密钥 `0.482`。
- **PRINTcipher-48 全 48 轮 CP-SAT 不变子空间（Leander et al. CRYPTO 2011）**：CP-SAT 自动证明最优 **codim=30**（18 自由位 / 30 固定位），弱密钥 `205cc4000b4092f000a0` 全 48 轮命中 **500/500 (100%)** vs 随机密钥 **0/500**。
- **AES-128 子空间轨迹（Grassi–Rechberger–Rønjom EUROCRYPT 2016/2017）**：1 字节对角陪集（256 明文）经 1 轮精确落入列陪集（12/16 恒定字节），3 轮全 **16/16 字节零和平衡** vs 5 轮随机阴性对照 0/16。

> **复现单条命令示例**：`symagent invariant`

## 实验 12：Wave-8 64 轮滑动攻击、TEA/DES/PRINCE 密钥对称性、56×S 盒 BCD 代数次数与精确 RX 差分证明

- **64 轮轮数无关滑动攻击（Biryukov–Wagner FSE 1999 / EUROCRYPT 2000）**：1 周期 64 轮 Feistel 从 512 明文生日池自动恢复唯一密钥 `0xa7`；2 周期交替密钥 64 轮 Feistel 精确恢复 `['0x5c', '0xe3']`。
- **真实算法等价密钥、互补与反射对称性**：全 64 轮 TEA 4×等价密钥（128→126 bit）验证通过；全 16 轮 DES 互补性质、4/4 弱密钥对合与 6/6 半弱密钥对全部实测通过；全 12 轮 PRINCE α-反射对称性验证通过。
- **全 56×S 盒 BCD (FSE 2011) 代数次数与高阶差分零和**：32×4-bit + 24×8-bit S 盒快速 Möbius ANF 全量审计（AES max deg=7、PRESENT max deg=3），实测 2 轮 PRESENT-64 4-bit 陪集 **64/64 位精确零和** vs 6 轮对照 `0xa6fcceb2ccb06e00`。
- **精确旋转异或（RX）差分（Daum / Ashur–Liu ToSC 2016）**：Daum 闭式公式全 `18/18` 穷举一致；O(n) RXDP 状态转移 DP 在 4-bit 上与穷举 **`4096/4096` (100%) 逐项精确吻合**；3 轮 SPECK32/64 对齐 RX 密钥实测 **z=109.33** vs 随机密钥对照 z=0.22。

> **复现单条命令示例**：`symagent slide-rx`

## 实验 13：Wave-9 工作模式、AEAD 与哈希 6 合 1 实时攻防实验（CBC 填充预言机 / GCM Forbidden / CBC-MAC / OCB2 / CTR / SHA-256 长度扩展）

- **CBC 填充预言机（Vaudenay EUROCRYPT 2002）vs Encrypt-then-MAC**：AES-128-CBC 仅用 **1199** 次查询、SM4-128-CBC 仅用 **2191** 次查询即全块恢复 `VAUDENAY_CBC_OK`；Encrypt-then-MAC 100% 拦截篡改。
- **AES-GCM Nonce 重用 Forbidden Attack（Joux 2006 / WOOT 2016）vs AES-GCM-SIV**：2 条共享 Nonce 密文精准恢复 128-bit GHASH 密钥 `H=b83b533708bf535d0aa6e52980d53b78` 并伪造通过真实 PyCryptodome 验签的新明文 `TRANSFER_$99999!`；RFC 8452 AES-GCM-SIV 免疫二次一密泄露。
- **原始 CBC-MAC 2 查询拼接伪造 vs ECBC-MAC / CMAC** & **OCB2 1 查询极简伪造（CRYPTO 2019）vs OCB1 / OCB3**：原始 CBC-MAC 与 ISO 19772 OCB2 现场 100% 伪造通过，ECBC-MAC、SP 800-38B CMAC、OCB1 与 RFC 7253 OCB3 全部拒绝。
- **CTR/OFB 篡改 vs SP 800-232 Ascon-AEAD128 & XAES-256-GCM** & **SHA-256 无密钥长度扩展 vs SHA-512/256 / SHA-3 / Ascon-Hash256 / BLAKE3-Keyed / HMAC**：无密钥纯 Python SHA-256 状态续推精准命中 `hashlib.sha256`（`2697f932e3e45f2e...`），5 大现代原语全部免疫。

> **复现单条命令示例**：`symagent mode-lab`

## 实验 14：Wave-10 全库 17 维度真实性与时效性自动审计（kb-audit）及 15 项新标准原语实测

- **8 维度自动化知识库真实性与时效性审计（`kb_freshness_auditor`）**：全部 **17/17** 项零异常通过（`total_issues=0`），覆盖 **356** 算法档案、**245** 项国际/国密标准（校验 SP 800-38G Rev.1 移除 FF3/FF3-1 与 IRTF RFC 10032 正式发布状态）、**1050** 篇 100% 唯一文献与 1-to-1 可运行复现引擎、**691** 条数学一致攻击基准、**175** 个可执行模板与 **318** 篇 2024–2026 前沿论文。
- **Wave-10 9 项核心新原语现场验证（9/9 全部通过）**：NIST SP 800-38G Rev.1 **AES-128-FF1**（Sample 1 `2433477484` & Sample 2 `6124200773`）、NIST SP 800-232 §5.3 **Ascon-CXOF128** 四重域隔离、**AEGIS-128** 5 状态封装/解封、IRTF **HChaCha20** §2.2.1 与 NaCl **HSalsa20**、NIST SP 800-108 **Counter/Feedback/Double-Pipeline** 3/3 隔离、RFC 4196 **SEED-128-CBC**（`5ebac6e0...`）、RFC 2286 **HMAC-RIPEMD160**（`24cb4bd6...`）及 **Chaskey-8 vs Chaskey-12** 标签分离。

> **复现单条命令示例**：`symagent kb-audit`

## 实验 15：Wave-11 4合1 FPE 小域密码分析（/fpe-lab）、4合1 海绵与特征p ZK 实验室（/sponge-lab）、12维深层审计及 15 项新标准原语

- **4 合 1 FPE 小域密码分析实验室（`symagent fpe-lab` / `/fpe-lab`）**：**4/4** 全部通过——CRYPTO 2017 FF3 分裂 Tweak 2 轮滑动命中率 `1.0` vs AES-FF1 零碰撞；CCS 2016 小域 Feistel 3 轮统计偏差 `z=5.55`；Swap-or-Not & Cycle-Walking 严格双射；NIST SP 800-38G Rev.1 `N >= 10^6` 合规审计通过。
- **4 合 1 海绵、置换与特征 p ZK 哈希实验室（`symagent sponge-lab` / `/sponge-lab`）**：**4/4** 全部通过——15 种标准海绵/XOF 域完全两两分离；3 轮 Ascon-p[3] 5-bit 立方达 **320/320** 全平衡；ASIACRYPT 2025 特征 p 积分定理（F_29 / F_257）与 7 款 ZK 原语、12 种海绵量子界矩阵全部核验通过。
- **12 维度深层知识库取证审计与 Wave-11 15 项新原语（8/8 现场向量通过）**：`kb-audit` **17/17** 零异常（356 算法、1050 文献、245 标准、175 模板，0 占位作者、0 空摘要、0 跨域名 RFC/DOI 重复）；现场通过 3GPP TS 35.223 `128-EIA3` (`c8a9595e`)、RFC 3962 `AES-CBC-CTS` (`c6353568...`)、Telegram `AES-IGE` 4/4 乱码传播、Kerberos v4 `AES-PCBC` Kohl-1989 双块交换抵消、FIPS 202 `SHA3-384/512` & `HMAC-SHA3-512`、OpenSSL `Camellia-CFB/OFB` 等全部验证。

> **复现单条命令示例**：`symagent fpe-lab` · `symagent sponge-lab` · `symagent kb-audit`

## 实验 16：Wave-12 300 算法里程碑、4合1 3GPP 通信/KDF/宽分组实验室（/telecom-kdf-lab）与 12 维全量取证审计

- **4 合 1 3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室（`symagent telecom-kdf-lab` / `/telecom-kdf-lab`）**：**4/4** 全部通过——3GPP TS 35.203 `KASUMI-f9` 精确命中 `f63bd72c`、128-EIA3 重放 COUNT 3 查询线性伪造=`True`、Kohl 1989 PCBC 块交换抵消=`True`、6 块长 HMAC 超长密钥等价 vs `KMAC128` 免疫=`True`、`Rijndael-256` 1-bit 雪崩 `121/256` 与 `Threefish-1024` 1-bit 雪崩 `495/1024`。
- **300 算法里程碑与 12 维全量取证审计（`kb-audit`）**：全部 **17/17** 零异常（**356** 独立算法档案、**1050** 唯一文献与 1-to-1 可运行复现、**245** 项国际/国密标准、**175** 个可执行模板），Wave-12 9 组核心向量（`KASUMI-f9`/`128-UIA2`/`Ascon-Prf`/`Ascon-PrfShort`/`AES-FF3-1`/`SM4-CBC-CTS`/`HMAC-SHA3-224/384`/`HKDF-SHA3-256`/`PBKDF2-SM3`/`Rijndael-256`/`Threefish-1024`/`XXTEA`/`HalfSipHash`）9/9 全通过。

> **复现单条命令示例**：`symagent telecom-kdf-lab` · `symagent kb-audit`

## 实验 17：Wave-13 1,000 篇文献里程碑、315 算法、Engine #46 量子深度/Simon Q2/雪崩实验室（/quantum-lab）与 14 维深度审计

- **4 合 1 量子电路深度、Simon Q2 与跨家族雪崩实验室（`symagent quantum-lab` / `/quantum-lab`）**：**4/4** 全部通过——覆盖 16 款原语 NIST MAXDEPTH Grover T-depth 成本矩阵、GF(2) Simon Q2 实时隐周期恢复=`True`、13 家族 SAC 雪崩统计及 GOST R 34.13-2015 §A.1.6 官方向量命中=`True`。
- **1,000 篇文献里程碑与 14 维全量取证审计（`kb-audit`）**：全部 **17/17** 零异常（**356** 算法、**1050** 唯一文献与 1-to-1 实时复现、**245** 项国际/国密标准、**691** 条基准、**175** 个代码模板，含新增攻击覆盖/年份卫生与 BibTeX/知识图谱双同步核查），7/7 Wave-13 现场向量（GOST R 34.13-2015 Kuznyechik/Magma、RFC 7836 HMAC-Streebog、SM4-SIV、SM4-OCB3、SEED-GCM、Twofish/Serpent-CTR、HKDF/PBKDF2-SHA3、HMAC-BLAKE2b）全部通过。

> **复现单条命令示例**：`symagent quantum-lab` · `symagent kb-audit`

## 实验 18：Wave-14 330 算法、1,020 严格去重文献、Engine #47 硬件掩码/故障对策实验室（/masking-lab）与 15 维深度审计

- **4 合 1 硬件布尔掩码、S 盒乘法复杂度与故障对策攻防实验室（`symagent masking-lab` / `/masking-lab`）**：**4/4** 全部通过——1 阶 DOM-indep 探针均匀=`True` 且检出无寄存器毛刺泄露=`True`；2 阶 3 份额 ISW 穷举全 `512` 态两探针严格均匀=`True`；覆盖 16 原语 S 盒 AND 复杂度矩阵（AES/Ascon=`6.4×`）；双轨冗余拦截 `100/100` 单比特 DFA 故障却遭 CHES 2018 SIFA 无效故障旁路（`SEI=0.5`）。
- **330 算法 / 1,020 严格去重文献与 15 维深度取证审计（`kb-audit`）**：全部 **17/17** 零异常（含 Check 15 跨 ePrint/期刊语料去重=`True`，**356** 算法、**1050** 严格唯一文献与 1-to-1 实时复现、**245** 项国际/国密标准、**691** 条基准、**175** 个代码模板），6/6 Wave-14 现场向量（AES-256-GCM/CBC/CTR、KMACXOF128/256、Camellia/ARIA-OCB3、SM4-EAX、IDEA-CBC、Blowfish-CTR、HMAC/HKDF/PBKDF2-BLAKE2）全部通过。

> **复现单条命令示例**：`symagent masking-lab` · `symagent kb-audit`

## 实验 19：Wave-15 350 算法里程碑、1,050 去重文献、Engine #48 密钥承诺/XTS/封装实验室（/committing-lab）、全平台图谱零孤立与 16 维深度审计

- **4 合 1 密钥承诺（Invisible Salamanders）、全盘 XTS 与 RFC 3394 密钥封装实验室（`symagent committing-lab` / `/committing-lab`）**：**4/4** 全部通过——现场求解 `GF(2^128)` 线性方程构造真实 PyCryptodome AES-GCM 双密钥碰撞=`True`（CTX-GCM 与 SP 800-232 Ascon-AEAD128 均 100% 拦截）；实测 XTS-AES-256 跨快照静默块剪贴=`True`（AES-256-GCM/SIV-512 100% 拒绝）；RFC 3394 AES-256-KW 与国密 SM4-KW 64-bit AIV 拦截 `100/100` 与 `100/100` 随机单比特篡改。
- **350 算法里程碑 / 1,050 严格去重文献、全平台图谱零孤立与 16 维深度取证审计（`kb-audit`）**：全部 **17/17** 零异常（含 Check 16 全 56 方法卡完整性、规范算法家族与全平台知识图谱 `5907` 节点 / `14860` 边 / **`0` 孤立**；**356** 算法、**1050** 严格唯一文献与 1-to-1 实时复现、**245** 项标准、**691** 条基准、**175** 个模板），5/5 Wave-15 现场向量全通过。

> **复现单条命令示例**：`symagent committing-lab` · `symagent kb-audit`

## 实验 20：Wave-16 DeepSeek V3/R1 全栈深度适配、24 密码跨架构密钥恢复缝合（Engine #49）、ZK 素域求解（Engine #50）、SymAgent-Eval-40（Engine #51）与 17 维审计

- **24 密码跨架构自动化密钥恢复缝合（Engine #49，`/key-recovery-lab`）**：**7/7** 全通过——覆盖 12×4-bit SPN + 4×8-bit SPN（AES/SM4/Camellia/ARIA）+ 4×ARX（SPECK/SIMON/LEA/CHAM）+ 4×GFN（LBlock/TWINE/WARP/CLEFIA）共 **24** 种算法与差分/线性壳 Matsui-FFT/差分-线性三种范式，全部通过具体轮实测包络校验与防超码本/超穷举守卫。
- **ZK/FHE 素域代数求解（Engine #50，`/zk-algebraic-lab`） & SymAgent-Eval-40 消融（Engine #51，`/eval-bench`）**：ZK F_p 实验室 **4/4** 全通过；SymAgent-Eval-40 达成 **Config A `25.0%` → Config B `65.0%` → Config C `100.0%`**（并新增 `--live-llm` DeepSeek 实时消融模式）。
- **DeepSeek V3/R1 全栈深度适配 & 17 维审计**：双模型角色路由（`deepseek-reasoner` / `deepseek-chat`）、KV 前缀缓存静态前缀、`reasoning_content` 回合边界清洗、动态工具路由（`83 → 33`）、JSON/DSML 自愈与 Web SSE 流式传输 6/6 自检全过；`kb-audit` **17/17** 零异常（`total_issues=0`）。

> **复现单条命令示例**：`symagent key-recovery` · `symagent zk-algebraic` · `symagent eval-suite` · `symagent kb-audit`

## 实验 21：Wave-17–19 356 算法 / 774 KAT / 691 全核验攻击、差分&线性 Joint CP-SAT (SVG/TikZ)、4 架构自定义密码体检与 83 Agent / 47 MCP 工具闭环

- **知识库规模与 100% 攻击核验**：**356 算法** · **774 KAT 全通过** · **691 攻击基准（未核验=0）** · 17 维审计 `17/17`（0 issues）
- **差分 & 线性 Joint CP-SAT + SVG/TikZ 传播图**：PRESENT-80 差分 `OPTIMAL`（节省 `16b` 外围子密钥）、线性壳 `OPTIMAL`（节省 `32b` 外围子密钥）；SVG=`True` · TikZ=`True`
- **4 架构自定义密码体检工作台（`/designer`）**：`SPN4=True` · `ARX=True` · `Feistel=True` · `Sbox8=True` (NL=112)
- **工具与论文复现包闭环**：`83` Agent 工具 · `47` MCP 2.5 工具 · 论文附录包 `14` 文件（`157858` bytes）· `all_verified=True`
