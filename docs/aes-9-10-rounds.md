# AES 9–10 轮攻关记录（2026-12-17）

> 目标：回应“至少做到 9–10 轮”的要求，参考最新论文与其他密码方向，尝试不同方法并给出可复核结果。
> **核心边界：标准黑盒 AES-128 的完整 10 轮仍未被实用破解；本页把“黑盒 9–10 轮成本模型/结构下界”和“故障注入模型下 10 轮真实密钥恢复”严格分开。**

## 1. 黑盒 9–10 轮：现有论文能达到什么？

| 轮数 | 变体 | 攻击 | 数据 | 时间 | 内存 | 来源 | 是否实用 |
| ---: | --- | --- | ---: | ---: | ---: | --- | --- |
| 9/12 | AES-192 | DS-MITM + key-dependent sieve | 2^121 CP（round-3 变体 2^117） | 2^187.5（变体 2^182.4） | 2^185（变体 2^181） | Li–Jia–Wang, FSE 2014 | 否 |
| 9/14 | AES-256 | DS-MITM | 2^120 CP | 2^203 | 2^203 | Derbez–Fouque–Jean, EUROCRYPT 2013（ePrint 2012/477） | 否 |
| 10/14 | AES-256 | MITM（6-round distinguisher + 4 recovery rounds） | 2^105 CP | 2^253.2 | 2^189 bytes | Lu–Zhou, DCC 92:957–973 (2024) | 否 |
| 10/10 | AES-128 | Biclique | 2^88 | 2^126.18 | 2^8 | Bogdanov–Khovratovich–Rechberger, ePrint 2011/449 | 否（仅比 2^128 穷举快约 1.8 bit；Tao–Wu 2015 为 2^126.01 / 2^72 数据） |
| 12/12 | AES-192 | Biclique | 2^80 | 2^189.74 | 2^8 | 同上 | 否 |
| 14/14 | AES-256 | Biclique | 2^40 | 2^254.42 | 2^8 | 同上 | 否 |

结论：
- **黑盒 9–10 轮不存在现实可行的全密钥恢复**。对 AES-128，完整 10 轮已知最好结果仍是 biclique 家族（原论文 `2^126.18` 时间、`2^88` 数据；Tao–Wu 2015 改进到 `2^126.01` 时间、`2^72` 数据；ePrint 2014/932 全码本 biclique 类到 `2^125.56`），相对 `2^128` 仅快约 1.8–2.4 bit，不是实用破解。2026-12 新增的黑盒 10 轮方法组合负结果审计见 `docs/aes-blackbox-10-round-campaign.md`。
- AES-192/256 的 9–10 轮 MITM 数据/时间/内存仍达到 `2^105–2^253`，只能作为成本模型与文献对照，不能在本机重放。
- 这些结果已加入 KB：`kb/literature/aes-high-round.yaml`、`kb/benchmarks/aes-high-round.yaml`，并反映在 `aes_integral.plan(9/10)` / `symagent aes-attack --mode plan --rounds 9/10`。

## 2. 结构下界：全 10 轮 wide-trail active-byte 模型

- AES wide-trail 理论（Daemen–Rijmen）与形式化验证给出最少活跃 S 盒数：1→1、2→5、3→9、4→25、5→26、6→30、7→34、8→50、9→51、**10→55**。
- 平台 `analysis/aes_active.py` 的 CP-SAT 模型可以对 9/10 轮运行：
  - `aes_active.search(9, timeout=30, workers=4)` → 找到 51 个活跃 S 盒的候选轨迹（status=feasible，verified=true；30s 内未完成最优证明）。
  - `aes_active.search(10, timeout=30, workers=4)` → 找到 **55 个活跃 S 盒**的候选轨迹（status=feasible，verified=true；30s 内未完成最优证明；与已证明下界 55 一致）。
- 这使平台在**结构模型层面覆盖完整 10 轮**，但它是活跃字节下界/结构约束，不是差分概率或密钥恢复。

```powershell
symagent search --cipher aes --method differential --rounds 10 --engine cpsat-active --timeout 30
```

## 3. 跨方向灵感：从故障注入（DFA）实现真正的 10 轮密钥恢复

### 3.1 为什么选 DFA

- 参考 Piret–Quisquater (CHES 2003)、Giraud–Thillard (ePrint 2010/440) 与 AES-192/256 DFA 文献：故障攻击可以在**故障注入模型**下恢复完整 10–14 轮 AES 的主密钥，且计算量小。
- 我们实现的是一个更清晰、可单元测试的简化 DFA 变体（**不是黑盒攻击**）：
  - 故障模型：攻击者可在第 10 轮 SubBytes **输入**（第 9 轮 AddRoundKey 之后）对选定位置注入**单比特故障**；对同一明文可观察正确密文与故障密文。
  - 末轮没有 MixColumns，因此单个输入字节故障只会影响一个密文字节（经 ShiftRows 映射）。
  - 对末轮密钥字节 `k`，正确密钥满足 `InvSBox(C[p] xor k) xor InvSBox(C'[p] xor k)` 为 2 的幂；5 次故障/字节位置即可唯一过滤出 16 字节末轮密钥，再用 `invert_key_schedule_128` 恢复主密钥。
  - 默认共 16 × 5 = 80 个故障密文，纯 Python 约 0.02–0.03 秒完成。

### 3.2 实测结果（完整 10 轮 AES-128）

```powershell
symagent aes-attack --mode fault --rounds 10 --faults-per-byte 5 --seed 42 --json
# 或记录实验/报告/证据：
symagent aes-attack --mode fault --rounds 10 --faults-per-byte 5 --seed 42 --record
```

- 轮数：**10/10 轮**
- 状态：`recovered`；`verified=true`；`key_matched=true`
- 故障数：80 个单比特故障密文（每字节位置 5 次）
- 恢复：16 字节末轮密钥 + AES-128 主密钥
- 独立复核：重新加密正常密文、主密钥展开的末轮密钥与恢复值一致、重放存储的故障样本一致
- 新模块：`src/symagent/analysis/aes_fault.py`
- 新工具/CLI：`aes_attack(mode="fault")`、`symagent aes-attack --mode fault`
- 新契约：`fault-key-recovery`（第 11 类声明契约）：强制 `model_boundary` 说明故障模型且不是黑盒破解；报告出现“标准黑盒 AES 破解”等越界表述会 fail。
- 实验流水线：`pipeline.run_aes_fault_experiment` 写 runs/results/报告/证据/重放复现；`run_experiment(cipher="aes", method="fault-analysis", max_rounds=10)` 自动路由。
- 实际库记录：实验 **#126**（`aes-fault-analysis-20261217t105412`，completed/recovered/verified，恢复主密钥 `390c8c7d7247342cd8100f2f6f770d65`、末轮密钥 `a7527ec805a3a746434d80dafa2632b9`）；重放实验 **#127**（`reproduction_check` 通过）；`fault-key-recovery` 契约检查 **pass**（0 error / 0 warning，证据 #108）。

### 3.3 必须写清的边界

- 该结果**只在故障注入模型下成立**；攻击者需要能在第 10 轮 SubBytes 前精确注入单比特故障。
- 它**不是标准黑盒 AES-128 的破解**；无故障访问时 AES-128 仍然安全。
- 与 Piret–Quisquater 的原始模型（第 8/9 轮之间字节故障、2 个故障密文）不同：本实现使用更强的末轮输入单比特故障位置以换取可复现性和可测试性；KB 中的 `piret2003dfa` 仅作为 DFA 背景来源，不能把本实现写成原论文结果的复现。

## 4. 其他尝试/借鉴方向与未采用原因

| 方向 | 代表工作 | 结论 |
| --- | --- | --- |
| 黑盒 DS-MITM 自动搜索 | ePrint 2021/427、ePrint 2025/2213（AES-based hashing MILP，10-round AES-256 伪原像 time 2^120 / memory 2^48）、Triangulating MITM（ePrint 2026/598） | 可用于后续自动化建模，但 9–10 轮密钥恢复复杂度仍 `2^105+` 数据/`2^189+` 内存/`2^253+` 时间，本机不可全量复现；已加入 KB 与规划。 |
| 条件线性 / 线性区分器 | ePrint 2026/1563、ePrint 2023/398（JOC 2025） | 4 轮条件线性/线性区分器数据仍 `2^115+`；不能达到 9–10 轮黑盒密钥恢复。 |
| 不可能多面体 | ePrint 2026/1963 | 7 轮 AES-192（2^16 CP）、8 轮 AES-256（2^24 CP）；未达到 9–10 轮。 |
| 相关密钥攻击 | ePrint 2009/317、CiC 2026 related-key differential AES-256（13 轮弱密钥） | 需要 related-key 能力，不属于标准单密钥模型；不能计入标准 AES 破解。 |
| 神经网络 / DNN 实现攻击 | ePrint 2026/1919、2026/734、2025/288 | 只针对连续实数 oracle 或 DNN 实现；不是标准 Boolean AES。 |
| White-box AES | ePrint 2026/2729（WBSLT） | 只针对白盒查表实现；不是标准黑盒 AES。 |
| 故障注入 DFA | Piret–Quisquater 2003、Giraud–Thillard 2010、本文实现 | **已实现**：故障模型下完整 10 轮 AES-128 主密钥恢复（80 故障密文，独立复核）。 |

## 5. 下一步可以继续做的（不夸大）

1. **更强故障模型**：实现 Piret–Quisquater 的原始位置（第 8/9 轮之间的字节故障、2 个故障密文）或 Giraud–Thillard 版本，扩展到 AES-192/256；这仍是故障模型，不是黑盒。
2. **9–10 轮黑盒自动攻击搜索**：参考 ePrint 2025/2213 / 2021/427 的 MILP 模型，建立 AES-192/256 9–10 轮 MITM 配置搜索器；目标是在模型层面复现或改进 `2^121/187.5/185`、`2^105/253.2/189` 等成本，而不是声称本机跑出密钥。
3. **10 轮 wide-trail CP-SAT 最优性证明**：当前 30s 内返回 feasible 55；可加对称破缺/固定端点把“找到 55”提升为“证明最优 55”，作为完整 10 轮结构下界证书。

## 6. 黑盒 10 轮方法组合负结果（2026-12-17 更新）

> 追加：黑盒 10 轮之后又做了跨密码方法迁移实验（cube/yoyo/subspace/value-MITM/SAT），见 `docs/aes-method-transfer-lab.md`；实验 #130/#131，契约 #117 pass，仍未恢复 10 轮密钥。

- 已新增 `docs/aes-blackbox-10-round-campaign.md` 与 `analysis/aes_blackbox_campaign.py`：在标准单密钥黑盒模型下枚举 8 类方法组合（积分+partial sums/FFT、mixture differential、boomerang、impossible polytopic、DS-MITM、biclique、局部反演 cycle finding、代数/SAT），并运行 10 轮积分探针、10 轮 wide-trail 探针与局部反演小规模复现。
- 实际库负结果实验 **#128**（`aes-blackbox-campaign-20261217t111721`，verified，`status=no_practical_blackbox_break`，`practical_blackbox_break=false`，未恢复密钥）；重放 **#129** 与 `reproduction_check` 通过；第 12 类契约 `blackbox-campaign` 检查 **pass**（证据 #113）。
- 局部反演预印本 arXiv:2608.22904 的审计见该文档第 4.3 节：partial-key 实验依赖 48–64 位已知密钥；n=128 预期 ~`2^64` 次顺序黑盒调用、起点循环概率 ~`2^-63.67`；“fast powering”仍为 `2^k` 次叶子调用。**未发现真正意义上的黑盒 10 轮 AES 破解。**
