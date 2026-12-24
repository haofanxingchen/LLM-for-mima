# AES 改进与可执行攻击路线（2026-12-17）

> 目标：围绕“用 SymAgent 完成 AES 的破解”这一需求，补齐平台真正能跑、能复核、能写进论文的 AES 能力，同时把**不能声称的部分**写清楚。
>
> **最新文献补充（2026-12-17）**：继续实现前已调研 2024–2026 最新 AES 文献，详细摘要与按轮数对比见 `docs/aes-latest-literature-2026-12.md`；本轮新增文献记录见 `kb/literature/aes-recent.yaml` 和 `kb/benchmarks/aes-recent.yaml`。要点：IET 2025 已证明 5 轮及以上无经典积分区分器；5 轮最佳 CP 密钥恢复仍是 mixture differential（约 2^21.5）；6 轮最佳为 Square+partial sums+FFT（2^33 CP / 2^46.4 additions, EUROCRYPT 2024）；7 轮 AES-128 DS-MitM 最新为 cross-ratio（2^97 data / 2^92.4 online enc / 2^92 mem, ePrint 2026/1549）；4 轮低数据新纪录为 Polytopic Sieving（3 CP / 2^40 time, ePrint 2026/1865）；AES-192/256 低数据新结果为 impossible polytopic（ePrint 2026/1963）；完整 AES 仍未被实用破解。
>
> **9–10 轮攻关补充**：新增 `docs/aes-9-10-rounds.md`。黑盒 9–10 轮按论文成本建模（9 轮 AES-192/256 MITM、10 轮 AES-256 MITM、10 轮 AES-128 biclique）；结构层面 10 轮 wide-trail 活跃 S 盒下界 55；**故障注入模型**下新增 `analysis/aes_fault.py`，用第 10 轮输入单比特故障 80 个故障密文端到端恢复完整 10 轮 AES-128 主密钥（独立复核；不是黑盒破解，详见该文档）。
>
> **黑盒 10 轮方法组合负结果（2026-12-17）**：新增 `docs/aes-blackbox-10-round-campaign.md`、`analysis/aes_blackbox_campaign.py` 与 `analysis/aes_local_inversion.py`。平台在单密钥黑盒模型下枚举 8 类方法组合并运行 10 轮探针，结论是**没有找到实用黑盒 10 轮 AES-128 密钥恢复**（实验 #128/#129，契约 #113 pass，未恢复密钥）；2026-08 局部反演预印本 arXiv:2608.22904 的 partial-key 实验不能外推为完整 AES 破解。
>
> **跨密码方法迁移实验（2026-12-17 追加）**：新增 `docs/aes-method-transfer-lab.md` 与 `analysis/aes_method_transfer.py`：迁移并实测 cube/高阶差分（3 轮积分对照成立、10 轮随机 cube 无零和）、yoyo game（4 轮精确、5/10 轮失败）、subspace trail（D0→C0→M0 精确 2 轮、下一轮秩 64 塌缩）、value-MITM 字节依赖（第 2 轮后全 16 主密钥字节依赖、无 disjoint split）、限时 SAT（1 轮 sat ~3.8s、10 轮 8s 超时）。实际库实验 #130/#131，契约 #117 pass，仍未恢复 10 轮密钥。
>
> **5 轮 retracing boomerang / yoyo 全密钥恢复（2026-12-17 最新进展）**：新增 `analysis/aes_retracing_boomerang.py` 与 `docs/aes-5-round-retracing-boomerang.md`，复现公开 5/10 轮 AES-128 全密钥恢复（ACC 模型；数据 2^15、时间 2^16.5、内存 2^9；Dunkelman–Keller–Ronen–Shamir, EUROCRYPT 2020 / J. Cryptol. 2024）。实际库实验 **#134**（`aes-retracing-boomerang-20261217t123959`，recovered/verified，恢复 FIPS 测试密钥 `000102030405060708090a0b0c0d0e0f`）、重放 **#135**；`reproduction_check` 通过；第 14 类契约 `reduced-round-key-recovery` 检查 **pass**（证据 #125）；基准对比 `within_benchmark`。**这是 5/10 轮公共基线复现，不是 10 轮完整 AES 破解，也不比公开更强。**
>
> **结构/代数/key-schedule 桥接持续审计（2026-12-17 至 2026-12-24，实验 #138–#165）**：method-transfer 顶层探针扩展至 17 个：4 轮 impossible differential 结构、轮密钥 1408 bit 线性/仿射秩 448/449 与 960 个已知字 XOR 关系、AES S-box 代数次数 7/二次关系 39/10 轮约 7800 二次方程相对 128 万线性化单项式、key-schedule activity 松弛与精确 byte-XOR 模型均得最少 4 个活跃 SubWord S 盒，并找到 DDT 可实现 4 活跃 S 盒差分 trail（4 个转移 DDT 计数均 4，DDT 乘积 weight 2^-24，最优性成立；base key `ea26c4ffd62ef1f4e55d6eed8a07a986` 验证 11 个轮密钥差分）；固定该 trail 的轮密钥差分对完整 10 轮 cipher 做精确 byte-XOR activity 松弛，CP-SAT 对偶下界证明 ≥35 个活跃 cipher S 盒（可行解 66），单 trail related-key DP ≤2^-210、数据 ≥2^210，结合 key-schedule weight 2^-24 仍 ≤2^-234，远高于 2^128；新增内部差分/列对称与旋转对称迁移审计：AES 线性层仅与列旋转 colrot1/2/3 交换，周期 1（32-bit）/周期 2（64-bit）对称子空间在无密钥轮保持，但 key schedule 使对称轮密钥仅出现在 K0（rounds1–10 全 0/48），标准密钥下初始 AddRoundKey 后对称存活 0/48、内部差分投影平均活跃字节 7.9792/8，S-box/MixColumns 无字节内旋转对称；新增 BCT/弱密钥对称连续串与结构拼接审计：S-box BCT 最大 6（boomerang uniformity 6，hist {2:31620,4:255,6:510}，switch prob 6/256=2^-5.415 vs DDT 2^-6）、Z3 证明全部 8 个 4 连续周期 2 对称轮密钥窗口 UNSAT（最长连续对称轮密钥 3，零密钥示例状态对称最多维持 2 完整轮，r3/r10 破坏）、4 项结构拼接评估全部负结果；related-key boomerang 分拆 3+7/5+5/7+3 的部分轮 activity 对偶下界合计 36/38/35 活跃 S 盒，标准 boomerang 数据下界 2^432/2^456/2^420，最小 2^420 >> 2^128；新增 slide/自相似审计：key-schedule 单轮更新不动点给出恰好 10 个弱密钥、每个仅一对相邻相等轮密钥、无 3 连续相等（最大 2）、弱密钥类占比 2^-124.68 且钥匙编排非周期/末轮无 MixColumns，slide 不可迁移；新增 DLCT 差分-线性连通表审计：max|DLCT|=32（归一化偏差 2^-3），直方图 {8:21420,16:18870,24:13260,32:3315}，非零/零对 56865/8160，示例最大对 (0x01,0x07) 带符号 -32，与 LAT max=32 同阶；新增 mixture/exchange 恒等式审计：Lemma1/Lemma2/Theorem1/4 轮 exchange-difference relation 全部 48/48 匹配，精确结构止步 4 轮；新增代数免疫审计：8 个坐标 AI=4，255 个非零线性组合 AI 直方图 {4:255}，无 degree≤3 零化子；新增中国玄学/术数启发式审计：梅花易数/六爻/奇门/干支五行/先后天八卦 5 种映射在 key-byte 排名（均值 104.69–144.13 vs 127.5，|z|≤2.14）、Hamming 距离（63.10–65.58 vs 64，|z|≤1.94）和 5 个 16-bit 10 轮 cube（全零输出字节均 0）上与随机猜测统计一致，无加速；新增阴阳/太极/五行生克/洛书对宫/卦变启发式审计：5 种对立映射在 key-byte 排名 104.73–138.27、互补成对候选排名 114.35–135.23、Hamming 63.75–65.25/128、5 个 16-bit 10 轮 cube 全零字节 0，S-box 互补/位反转/半字节交换匹配 2/0/2/256，key-schedule 互补匹配（除 K0）=0，密文互补 Hamming 62.81/128；统计均与随机一致，无互补对称或加速。这些结果均为密钥差分自由度/结构负界或迁移失败，**不是标准单密钥黑盒 10 轮密钥恢复**。实验 #164/#165，契约 #185 pass；详见 `docs/aes-method-transfer-lab.md` 第 6 节。

## 1. 先说结论：完整 AES 没有被实用破解

- **AES-128 完整 10 轮**：目前公开最好的单密钥攻击是 biclique 家族：Bogdanov–Khovratovich–Rechberger（ePrint 2011/449）时间 `2^126.18`、数据 `2^88`、存储 `2^8`；Tao–Wu（ACISP 2015）改进到时间 `2^126.01`、数据 `2^72`；ePrint 2014/932 的全码本 biclique 类到 `2^125.56`；相对 `2^128` 暴力搜索只有约 1.8–2.4 bit 的边际加速，**不是实用破解**。2026-12 的黑盒 10 轮方法组合负结果审计见 `docs/aes-blackbox-10-round-campaign.md`（实验 #128/#129，契约 #113 pass，未恢复黑盒密钥）；跨密码方法迁移实验见 `docs/aes-method-transfer-lab.md`（实验 #130/#131，契约 #117 pass，仍未恢复 10 轮密钥）。
- **AES-192 / AES-256 完整轮**：公开的显著结果（AES-192 12 轮 time `2^176`、AES-256 14 轮 time `2^99.5`）是 **related-key boomerang**（Biryukov–Khovratovich，ePrint 2009/317），需要攻击者控制相关密钥，**不能当成单密钥 AES 被破解**。
- 因此“完成 AES 的破解”在平台上应被拆成可验证的研究目标：
  1. 复现 reduced-round AES 的确定性攻击与区分器；
  2. 把 5–10 轮的前沿攻击路线做成可建模/可规划/可审计的研究任务；
  3. 完整 10 轮只允许引用 KB 中已核验的文献记录，不能把 reduced-round 结果包装成 full-round 结论。

## 2. 本轮新增的 AES 能力

| 能力 | 位置 | 说明 |
| --- | --- | --- |
| 纯 Python AES-128/192/256 参考模型 | `src/symagent/ciphers/aes.py` | 支持减少轮数 `rounds=1..max`（AES-128=10/AES-192=12/AES-256=14）、标准末轮省略 MixColumns，或 `final_mixcolumns=True` 强制每轮 MixColumns；含通用 `expand_key`、`invert_key_schedule_128`、`rounds` 默认为完整轮数、加密/解密和 `AesReducedCipher`；完整 10/12/14 轮与 FIPS-197 C.1/C.2/C.3 一致 |
| 3 轮积分区分器 | `src/symagent/analysis/aes_integral.py` | 1 个活跃输入字节、256 个明文的集合，经 3 个完整 AES 轮后 16 个输出字节异或和均为 0（经典 Square 性质，AES-128/192/256 均适用）；跨随机密钥/基值试验并返回 `model_boundary` |
| 4 轮 Square 积分密钥恢复 | `src/symagent/analysis/aes_integral.py` | 3 个完整轮 + 标准末轮（SubBytes/ShiftRows/AddRoundKey，无 MixColumns）：逐字节猜末轮密钥、InvSubBytes 后做平衡过滤、多集合求交；恢复 16 字节末轮密钥后反向展开 AES-128 密钥编排得到主密钥；独立 re-encryption + key-schedule 一致性复核 |
| 注册表 / 流水线 | `analysis/registry.py`、`research/pipeline.py` | `run_search("aes", "integral"/"key-recovery", 4, ...)`；`run_experiment("aes", "integral", max_rounds=4)` 走专用实验记录；AES-192/256 仅积分区分器（`variant`）；报告/运行/结果指标/证据/重放/复现检查全部打通 |
| CLI | `cli.py` | `symagent aes-attack --mode attack/distinguish/plan/fault/campaign/transfer`（`--variant AES-128/192/256`；plan 输出 4–14 轮最新文献景观；fault 为 10 轮单比特故障模型 DFA；campaign 为黑盒 10 轮方法组合负结果审计；transfer 为跨密码方法迁移实验）；`--record` 写实验/报告/证据；`symagent search --cipher aes --method integral --rounds 4 --engine square-integral` |
| 10 轮故障模型 DFA | `analysis/aes_fault.py` | 单比特故障注入末轮 SubBytes 输入（第 9 轮 AddRoundKey 后）；每字节 5 次故障（共 80 个故障密文）恢复末轮密钥并用 `invert_key_schedule_128` 恢复主密钥；独立 re-encryption/密钥编排/故障重放复核；契约 `fault-key-recovery`；**不是黑盒 AES 破解**，详见 `docs/aes-9-10-rounds.md` |
| 黑盒 10 轮方法组合负结果审计 | `analysis/aes_blackbox_campaign.py`、`analysis/aes_local_inversion.py` | 枚举 8 类黑盒单密钥方法与组合；运行 10 轮积分平衡探针（0/16 balanced）、10 轮 wide-trail CP-SAT 探针（feasible 55，verified）、局部反演小规模复现与全 128-bit 成本审计；结论 `no_practical_blackbox_break`、未恢复密钥；详见 `docs/aes-blackbox-10-round-campaign.md` |
| 跨密码方法迁移与杂糅算法实验 | `analysis/aes_method_transfer.py` | 实测 cube/高阶差分（3 轮对照零和、10 轮随机 cube 无零和）、yoyo game（4 轮精确、5/10 失败）、subspace trail（2 轮精确、下一轮秩 64 塌缩）、value-MITM 字节依赖（第 2 轮全 16 字节依赖、无 disjoint split）、限时 SAT（1 轮 sat 3.8s、10 轮 8s 超时）；结论 `no_practical_blackbox_break`；详见 `docs/aes-method-transfer-lab.md` |
| 5 轮 retracing boomerang / yoyo 全密钥恢复 | `analysis/aes_retracing_boomerang.py` | 复现公开 5/10 轮 AES-128 全密钥恢复（ACC 模型；数据 2^15 / 时间 2^16.5 / 内存 2^9；EUROCRYPT 2020 / J. Cryptol. 2024）；4 个列旋转恢复全部 16 字节主密钥，独立 5 轮 re-encryption 复核；**公共 5 轮基线复现，不是 10 轮完整 AES 破解**；实验 #134/#135，契约 #125 pass；详见 `docs/aes-5-round-retracing-boomerang.md` |
| Agent 工具与技能 | `agent/tools.py`、`kb/skills/aes-cryptanalysis/SKILL.md` | 工具 `aes_attack` 支持 attack/distinguish/plan/fault/campaign；`run_experiment` 支持 AES integral/fault-analysis/blackbox-campaign 路由；技能包写入 FIPS 边界、4 轮攻击、10 轮 fault-model、黑盒负结果与局部反演警告 |
| 能力矩阵 | `capabilities.py` | AES 的 `integral`/`key-recovery` 由 `square-integral` 实现，`fault-analysis` 由 `single-bit-dfa` 实现（fault-model），`blackbox-campaign` 由 `campaign-audit` 实现（黑盒负结果审计）；三者边界均在能力行中注明 |
| 知识库 | `kb/benchmarks/aes-integral.yaml`、`kb/literature/aes-square.yaml`、`kb/literature/aes-high-round.yaml`、`kb/benchmarks/aes-high-round.yaml`、`kb/ciphers/aes.yaml`、`kb/methods/method-cards.yaml` | 3 轮积分/4 轮 Square 平台复现记录；9–10 轮 MITM 与 biclique 文献；新增 Tao–Wu 2015 biclique 基准（2^126.01 / 2^72）与 arXiv:2608.22904 文献记录（不登记为已验证攻击）；补充 FIPS-197 C.2/C.3 向量与 S-box 组件检查 |
| 文档 | `docs/aes-cryptanalysis.md`（本文件）、`docs/aes-9-10-rounds.md`、`docs/aes-blackbox-10-round-campaign.md` | 结论、复现结果、黑盒负结果审计、边界和下一步路线 |
| 声明契约 | `src/symagent/contracts.py` | 13 类声明契约：含第 10 类 `integral-key-recovery`、第 11 类 `fault-key-recovery`、第 12 类 `blackbox-campaign`、第 13 类 `method-transfer`（均强制负结果/模型边界并拦截越界表述） |

## 3. 可直接复现的实验

### 3.1 3 轮积分区分器

```powershell
symagent aes-attack --mode distinguish --rounds 3 --trials 3 --seed 1
```

预期结果：`status=balanced`，`balanced_bytes_count=16`，`balanced_byte_mask=ffff`，`verified=true`；模型边界注明是“3 个完整轮（含 MixColumns）+ 1 个活跃字节 -> 16 个输出字节平衡”，**不是全 10 轮区分器**。

### 3.2 4 轮 AES-128 Square 密钥恢复（可运行）

```powershell
symagent aes-attack --rounds 4 --sets 3 --seed 42
```

本机实测（Python 实现，seed=42）：

- 状态：`recovered`，`verified=true`，`key_matched=true`
- 数据：`sets=3` × 256 = **768 个选择明文**（`data_log2=9.585`）
- 时间模型：`16 × 256 × 256 × 3 = 3,145,728` 次平衡检查（`2^21.585`；每集合基础量 `2^20`），实际 Python 用时约 0.36s
- 恢复主密钥：`390c8c7d7247342cd8100f2f6f770d65`
- 恢复末轮密钥：`061ed71ad7a294291ebd74d0c7fac050`
- 独立复核：重新加密校验样本 + 主密钥展开末轮密钥一致，`verification.ok=true`
- 模型边界：**4/10 轮 reduced-round AES-128；未破解 5–10 轮或完整 AES**
- 该实验已写入实际库（实验 #124，`completed`），并通过 `reproduction_check`（重放实验 #125）与专用 `integral-key-recovery` 契约检查（0 error / 0 warning）。

写入实验/报告/证据库：

```powershell
symagent aes-attack --rounds 4 --sets 3 --seed 42 --record
# 或
symagent research --cipher aes --method integral --max-rounds 4 --engine square-integral
```

当前实际库中已记录该实验 **#124**（`aes-integral-20261217t100953`，completed/verified），并用 `experiment-reproduce 124` 生成重放实验 **#125**（`recovered_key_hex`、末轮密钥、data/time 字段全部一致，`reproduction_check` 通过）；`contract-check 124` 使用专用 `integral-key-recovery` 契约，结论 **pass**（0 error / 0 warning）。

### 3.3 为什么只支持 4 轮，而不支持 1–3 轮直接复用？

- 1–3 轮标准 AES（末轮省略 MixColumns）的“平衡过滤”是退化的：部分密文字节是常量，或经过 2 个完整轮后每个字节是活跃字节的双射，错误密钥猜测的异或和同样为 0，因此 `square_attack` 明确只允许 `rounds=4`，避免把退化的全通过误报为密钥恢复。
- 3 个完整轮的积分区分器（`final_mixcolumns=True`）仍然是经典且正确的区分器，由 `distinguish` 单独验证。
- 5 轮及以上需要更大数据量/部分和（partial-sum）扩展、不可能差分、MITM 或条件线性等新模型，当前没有实现，`aes_integral.plan(5..10)` 返回 `not_implemented` 并给出边界。

### 3.4 黑盒 10 轮方法组合探索（负结果，2026-12-17）

```powershell
symagent aes-attack --mode campaign --rounds 10 --seed 42 --record --json
```

- 实际库：实验 **#128** `aes-blackbox-campaign-20261217t111721`（completed/verified，`status=no_practical_blackbox_break`，`practical_blackbox_break=false`，`recovered_key_hex=null`）；重放实验 **#129**；`reproduction_check` 通过；第 12 类契约 `blackbox-campaign` 检查 **pass**（0 error / 0 warning，证据 #113）。
- 方法组合：Square+partial sums/FFT（6 轮）、mixture differential（6 轮 AES-128）、boomerang（6 轮）、impossible polytopic（7 轮 AES-192/8 轮 AES-256）、DS-MITM+cross-ratio（7 轮 AES-128）、biclique（10/10 轮但 `2^126.18` 非实用）、局部反演 cycle finding（不构成完整密钥恢复）、代数/SAT（仅规划）。
- 本地探针：10 轮积分平衡 0/16；10 轮 wide-trail CP-SAT feasible 55（verified，非最优性证明）；局部反演 n=8/12/16/20/24 小规模复现显示 n=8 时 2/30 周期成功，n≥12 均准周期，全 128-bit 成本审计为 ~`2^64` 顺序黑盒调用（`fast powering` 不减少 `2^k` 叶子调用）。
- **结论**：没有发现、也没有恢复任何实用黑盒 10 轮 AES-128 密钥；详见 `docs/aes-blackbox-10-round-campaign.md`。fault-model DFA、related-key、white-box 等被显式排除，不计入黑盒结果。

## 4. 知识库中的 AES 攻击全景（当前 DB 记录）

| 变体 | 攻击类型 | 模型 | 区分轮 | 攻破/总轮 | Time log2 | Data log2 | 核验 | 来源 |
| --- | --- | --- | ---: | --- | ---: | ---: | --- | --- |
| AES-128 | biclique | single-key | - | 10/10 | 126.18 | 88 | ✅ | eprint-2011-449 |
| AES-128 | impossible-differential | single-key | 4 | 7/10 | 110 | 106 | 待核 | doi-10-1007-978-3-642-17401-8-20 |
| AES-128 | meet-in-the-middle | single-key | - | 7/10 | 99 | - | 待核 | eprint-2012-477 |
| AES-128 | linear (conditional) | known-plaintext | 4 | 4/10 | 115.28 | 115.28 | ✅ | eprint-2026-1563 |
| AES-192 | biclique | single-key | - | 12/12 | 189.74 | 80 | ✅ | eprint-2011-449 |
| AES-192 | boomerang | related-key | - | 12/12 | 176 | - | ✅ | eprint-2009-317 |
| AES-256 | biclique | single-key | - | 14/14 | 254.42 | 40 | ✅ | eprint-2011-449 |
| AES-256 | boomerang | related-key | - | 14/14 | 99.5 | 99.5 | ✅ | eprint-2009-317 |
| AES-128 | integral distinguisher | single-key | 3 | - | - | 8 | ✅（平台复现） | daemen1997square |
| AES-128 | integral key recovery | single-key | 3 | 4/10 | 20（每集合基准） | 8（每集合） | ✅（平台复现） | daemen1997square |

> 说明：biclique 10 轮并非实用破解；related-key boomerang 不适用于单密钥场景；4 轮 Square 与 3 轮积分区分器是本平台可运行、可复核的 reduced-round 基线。

## 5. 平台其他 AES 能力

- **Wide-trail active-byte 下界**（`analysis/aes_active.py`）：1/2/3/4/5 轮最少活跃 S 盒为 1/5/9/25/26；这是差分/线性路径活跃 S 盒下界，**不是差分概率或线性相关度特征**，不能写成 `probability_log2`。
- **S-box 组件检查**：`components.py` 现能解析 KB 中 `table_hex`，AES S-box 实测 `differential_uniformity=4`、`max_linear_bias=0.125`、`nonlinearity=112.0`。
- **官方 KAT**：AES-128 Appendix C.1、AES-192 C.2、AES-256 C.3 与零密钥向量全部可验证；`health.verify_vectors` 可重新运行。
- **Agent 工具**：`aes_attack` 可直接跑 attack/distinguish/plan，支持 `record=true` 写实验证据；`run_experiment(cipher="aes", method="integral", max_rounds=4)` 自动走 Square 攻击流水线；技能 `aes-cryptanalysis` 约束智能体先 KAT、再区分器、再密钥恢复，并禁止把 4 轮结果写成“破解 AES”。

## 6. 下一步：把 AES 研究推进到 5–10 轮（结合 2026-12 最新文献）

1. **先区分“可运行基线”与“文献成本规划”**：已新增 `aes_attack(mode="plan", rounds=N)` / `symagent aes-attack --mode plan --rounds N`，输出 4–14 轮最新文献景观（数据/时间/内存/来源/边界），并把可运行 Square 攻击与文献值严格分开。5 轮及以上当前均标记 `not_implemented`，不伪装成本机复现。
2. **5 轮最现实的可运行方向**：最新文献指出 5 轮 CP 密钥恢复最佳是 mixture differential（Bar-On et al., CRYPTO 2018，约 `2^21.5` 数据/时间/内存恢复 24 key bits，完整密钥 <2^25），而非经典积分。平台下一步可实现 **mixture differential 的 4 轮区分器/密钥恢复成本模型**（先用小规模参数验证区分器性质，再决定是否接受 `2^21+` 数据量级）；同时记录 Polytopic Sieving 5 轮 10 CP / `2^62` 时间作为对照。
3. **6 轮成本模型**：Square+partial sums+FFT（EUROCRYPT 2024，`2^33` CP / `2^46.4` additions）与 mixture differential（DCC 2026，`2^22.88` CP / `2^70.74` enc）已进 KB；可做透明的 partial-sum 分层/FFT 成本规划器，但 `2^33` 数据量超出本机，不应假称全量复现。
4. **7 轮建模方向**：参考 ePrint 2026/1549 的 cross-ratio DS-MitM（7 轮 AES-128：data `2^97`、在线 `2^92.4` enc、mem `2^92`）与 ePrint 2025/1552 的正向 MILP 不可能差分模型（对 AES 可恢复 7 轮最佳 ID 攻击），先把它们做成可审计的规划/自动搜索模型，而不是本机全量跑；Nasr–Carlini 2026-07 预印本（Möbius bridge，7 轮、`2^105` CP、时间 `2^89.3–91.4`）**非同行评审且完整攻击未运行**，只作候选记录。
5. **4 轮条件线性**：KB 已有 ePrint 2026/1563 记录（4 轮、time/data `2^115.28`、memory `2^61`）与 2023/398 的 4 轮线性区分器（`2^125.72` KP，直接恢复 32 key bits）；可用 CLAT/条件线性权重的 MILP 思路做模型研究，但数据复杂度仍远超本机。
6. **AES-192/256 与 oversized-key 模型**：纯 Python reduced-round 模型与积分区分器已支持 AES-192/256；最新 impossible polytopic（ePrint 2026/1963：7 轮 AES-192 `2^16` CP，8 轮 AES-256 `2^24` CP）与 mixture differential（DCC 2026：7 轮 AES-192/256 `2^23.25` CP / `2^137.36`）适合做成本对比与规划。相关密钥 boomerang 只能作为独立模型边界，不能混入单密钥结论。
7. **不要做的事**：不要尝试“5 轮经典积分区分器”（IET 2025 已证明不存在）；不要把 7 轮区分器/预印本/实现特定 DNN/white-box 攻击写成完整 AES 破解。

## 7. 复现命令

```powershell
# 3 轮积分区分器（支持 --variant AES-128/AES-192/AES-256）
symagent aes-attack --mode distinguish --rounds 3 --trials 3 --seed 1
symagent aes-attack --mode distinguish --variant AES-256 --rounds 3 --trials 1

# 4 轮 Square 密钥恢复（直接运行，仅 AES-128）
symagent aes-attack --rounds 4 --sets 3 --seed 42

# 4 轮 Square 密钥恢复（写实验/报告/证据）
symagent aes-attack --rounds 4 --sets 3 --seed 42 --record

# 走通用搜索/研究入口
symagent search --cipher aes --method integral --rounds 4 --engine square-integral --json
symagent research --cipher aes --method integral --max-rounds 4 --engine square-integral

# 最新文献景观与边界/复杂度规划（4–14 轮）
symagent aes-attack --mode plan --rounds 5
symagent aes-attack --mode plan --rounds 7 --json

# 测试
pytest tests/test_aes_integral.py tests/test_aes_active.py tests/test_platform_audit.py -q
```
