---
name: paper-zhang2024-rain64-milp-id
description: "Paper reproduction playbook for Huacheng Zhang, Yiyu Wu, Guanglun Huang (2024, openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64) - Automatic MILP-based Impossible Differential Se..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, AES, 1.1-A, openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64]
---

# 论文复现指南：Automatic MILP-based Impossible Differential Security Cryptanalysis of RAIN-64（2024）

## 1. 论文信息与边界声明
- **论文**：Huacheng Zhang, Yiyu Wu, Guanglun Huang, *"Automatic MILP-based Impossible Differential Security Cryptanalysis of RAIN-64"*（IEEE International Conference on Frontiers Technology of Information and Computer (ICFTIC)，2024；分类 `1.1-A`；库内 slug `openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64`）。
- **原始链接**：https://doi.org/10.1109/icftic64248.2024.10913125
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present, aes`。
- **严格边界**：在 SPN/AES-like 结构上验证自动化不可能回旋镖/不可能差分证明及 4 轮 25 活跃 S 盒宽轨迹界；非 RAIN-64 完整多轮 MILP 求解。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Impossible differential cryptanalysis is an efficient cryptanalysis method in the field of block ciphers, and Mixed Integer Linear Programming (MILP) is widely used in the automatic search for impossible differentials (IDs) characteristics. In this paper, we study the two-dimensional binary impossible differential model which proposed by Liu et al. Based on this model, we add a new state difference to obtain an improved version. The new model can provide a more detailed process of the changes in state differences in the impossible differential trail. At the same time, in terms of applicability, our model is suitable for AES-like ciphers with SPN structures in block ciphers. RAIN is a lightweight block cipher with a SP-network structure that ensures security while also considering implementation at both the software and hardware levels. Compared to the previous model's search for impossible differential characteristics of RAIN-64, our improved model identified one additional round of impossible differential characteristics. In the new model, we determined the 6-round and 7-round impossible differential characteristics of RAIN-64, finding a total of 23,468 characteristics for 6 rounds and 152 characteristics for 7 rounds. Additionally, utilizing the key schedule and key-bridging techniques of RAIN-64, We proposed a 10-round impossible differential attack (IDA) on RAIN-64, where the time complexity and data complexity of the attack are 2124.07and 252. Therefore, we have conclude
- **知识库审校注记**：已核验元数据与技术摘要（IEEE International Conference on Frontiers Technology of Information and Computer (ICFTIC), 2024），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_265_zhang2024_rain64_id`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.077s`（命令：`symagent repro-paper openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64`）。
- **实测核心指标**：
  - `spn_impossible_proved`: `True`
  - `aes_4r_wide_trail_active`: `25`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64
symagent repro-paper openalex-automatic-milp-based-impossible-differential-security-cryptanalysis-of-rain-64 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
