# 2026 研究方向雷达与防重复说明

> 数据来自 `symagent frontier --since 2025-01-01 --limit 5`，扫描时间 2026-12。
> `docs/frontier.md` 是自动生成的原始清单；本文是对它的判断，不是新颖性证明。

## 1. 最新方向速览

| 方向 | 2025–2026 近期主题 | 代表结果（扫描到） |
| --- | --- | --- |
| 差分 | 新算法 ARADI、Gaston、SipHash；自动化差分-线性 | Differential Cryptanalysis of ARADI；Differential Cryptanalysis of SipHash |
| 线性 | SAFER+ 多维线性、指数和、线性层 | Multidimensional Linear Cryptanalysis of SAFER+；Exponential Sums in Linear Cryptanalysis |
| 不可能差分 | SPARX-128、MSX 模乘、polytopic | Impossible Differential Cryptanalysis of SPARX-128 |
| 积分 | QARMAv2、ultrametric integral、量子退火 | New Integral Cryptanalysis of QARMAv2 |
| 回旋镖 | 四点精确框架、Mealy 机、TAGADA | An Exact Four-Wise Framework for Boomerang Cryptanalysis |
| 差分-线性 | ChiLow、Gaston、SIMON-like、Walsh 视角 | Differential-Linear Cryptanalysis and Cube Attacks on ChiLow |
| SAT/MILP 自动化 | BONC、现代求解器、CNF/SMT 编码评估 | Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis |
| ARX | SipHash、Ballet、GFSPX、memory-hard ARX | Differential Cryptanalysis of SipHash |
| Hash | sponge 差分碰撞、AES-based 原像、Cayley hash | Differential Collision Resistance of Feed-Forward Sponge Variants |
| LLM | 基准、智能体、可审计推理 | CryptanalysisBench；MechCrypto |

## 2. 不建议直接宣称“新结果”的方向

下面这些已经非常拥挤，平台可以**复现/比较**，但不要写成“首次发现”：

1. **PRESENT 5 轮差分/线性特征**：本次实验得到 2^-20 / 2^-8，属于教学/复现基线。
2. **PRESENT 10 轮差分特征**：本次 CP-SAT 得到 2^-41、20 个活跃 S 盒，需先和 Bogdanov 等及后续文献逐条比对，不能直接声称新。
3. **GIFT/SKINNY 基础 SAT 差分**：2026/2999 已系统评估 CNF/SMT 编码与多种求解器。
4. **通用“LLM 能不能做密码分析”基准**：CryptanalysisBench、ACTS、MechCrypto 已覆盖。
5. **通用 SipHash 差分**：2026 已有专门论文。
6. **通用 QARMAv2 积分**：2026 已有新积分分析。

## 3. SymAgent 更适合做的差异化

### 3.1 可复现性与失败模式

近期论文大多报告“最好结果”，很少系统报告：

- 同一模型在 SAT / CP-SAT / MILP 下何时超时；
- 何时返回 `feasible` 但明显劣于最优；
- 求解器输出与独立复核器何时不一致；
- 编码规模、变量数、约束数与可扩展性的关系。

这正好是 SymAgent 的强项：统一实验库、独立复核、跨后端比较、失败也落库。  
这可以写成“自动密码分析的复现性与失败模式”实验章，而不是又一个攻击论文。

### 3.2 前端雷达 + 实验证据链

每个实验都记录：

```text
论文依据 → 模型/编码 → 求解器 → 独立复核 → 与基准比较 → 失败原因
```

这在现有工具里较少见，适合作为平台贡献。

### 3.3 低重复风险的候选题目

| 候选 | 为什么相对不重复 | 平台现状 |
| --- | --- | --- |
| PRESENT/GIFT/SKINNY 上 SAT/CP-SAT/MILP 的可扩展性与失败模式 | 2026/2999 偏向 CNF/SMT 编码评估，跨 CP-SAT/MILP + 独立复核的系统比较仍少 | PRESENT 已有三后端；GIFT/SKINNY 待补模型 |
| 自动搜索结果的独立复核与错误分类 | 多数论文不公开失败轨迹 | 已有 DDT/LAT/模加复核器 |
| CryptanalysisBench 安全游戏接入 | 复用已有基准，不重复造基准 | 已有 MCP/实验流水线，待接游戏层 |
| 差分/线性聚类的可复现实验 | 2026 有理论论文，但公开可复现实验少 | 需要新增 hull/clustering 评估 |

## 4. 本次可保留的实验结果

### PRESENT 差分（CP-SAT）

| 轮数 | 概率 log2 | 活跃 S 盒 | 用时 |
| ---: | ---: | ---: | ---: |
| 5 | -20 | 10 | 5.57s |
| 6 | -24 | 12 | 11.66s |
| 7 | -28 | 14 | 14.16s |
| 8 | -32 | 16 | 20.94s |
| 9 | -36 | 18 | 14.53s |
| 10 | -41 | 20 | 26.65s |

SAT 在 6 轮 30s 超时；MILP 在 3 轮 30s 只能给出较差可行解。  
这些结果用于**后端比较与可复现性**，不是“新攻击”。

### PRESENT 线性（CP-SAT）

| 轮数 | 相关性 log2 | 活跃 S 盒 |
| ---: | ---: | ---: |
| 5 | -8 | 6 |

## 5. 下一步建议

1. 把 6–10 轮 CP-SAT 结果写入 `docs/engine-comparison.md` 的扩展表。
2. 用 `symagent frontier` 做开题前的固定动作：每个方向先看 2025+ 文献。
3. 若要继续做密码分析结果，优先选 GIFT/SKINNY 的“跨后端失败模式”，而不是再报一条 PRESENT 5 轮路径。
4. 若要接外部平台，优先 CryptanalysisBench 安全游戏，不重复造 LLM 基准。
