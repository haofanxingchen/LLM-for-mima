---
name: paper-biham2025-quantum-differential
description: "Paper reproduction playbook for Eli Biham (2025, crossref-10-1007-978-3-030-71522-9-572) - Differential Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, AES, 1.1-A, crossref-10-1007-978-3-030-71522-9-572]
---

# 论文复现指南：Differential Cryptanalysis（2025）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, *"Differential Cryptanalysis"*（Encyclopedia of Cryptography, Security and Privacy，2025；分类 `1.1-A`；库内 slug `crossref-10-1007-978-3-030-71522-9-572`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-71522-9_572
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present, aes`。
- **严格边界**：精确核验经典差分计数 O(2^w) 到量子计数/振幅放大 O(2^{w/2}) 的二次加速复杂度关系与 PRESENT S 盒 DDT 极值；非真实量子硬件。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present, aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In this paper, we propose a quantum version of the differential cryptanalysis which offers a quadratic speedup over the existing classical one and show the quantum circuit implementing it. The quantum differential cryptanalysis is based on the quantum minimum/maximum-finding algorithm, where the values to be compared and filtered are obtained by calling the quantum counting algorithm. Any cipher which is vulnerable to the classical differential cryptanalysis based on counting procedures can be cracked more quickly under this quantum differential attack.
- **知识库审校注记**：Crossref DOI 元数据草稿；需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_266_biham2025_quantum_diff`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper crossref-10-1007-978-3-030-71522-9-572`）。
- **实测核心指标**：
  - `present_sbox_max_diff_prob`: `0.25`
  - `classical_4r_queries_log2`: `12.0`
  - `quantum_counting_queries_log2`: `6.0`
  - `aes128_grover_queries_log2`: `63.651`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crossref-10-1007-978-3-030-71522-9-572
symagent repro-paper crossref-10-1007-978-3-030-71522-9-572 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
