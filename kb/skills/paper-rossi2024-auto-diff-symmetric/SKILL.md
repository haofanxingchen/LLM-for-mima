---
name: paper-rossi2024-auto-diff-symmetric
description: "Paper reproduction playbook for Matteo Rossi (2024, openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers) - Automatic differential cryptanalysis of symmetric ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers]
---

# 论文复现指南：Automatic differential cryptanalysis of symmetric ciphers（2024）

## 1. 论文信息与边界声明
- **论文**：Matteo Rossi, *"Automatic differential cryptanalysis of symmetric ciphers"*（PORTO@Iris，2024；分类 `1.1-A`；库内 slug `openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers`）。
- **原始链接**：https://openalex.org/W7217901059
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **严格边界**：运行 PRESENT 3 轮自动化 CP-SAT 差分搜索（最优权值 8.0）并核验 IR 兼容性；不含全 NIST LWC 候选自动化基准。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Symmetric cryptography plays a key role in our daily lives, securing the vast array of devices and applications we utilize, facilitating secure and fast communications, as well as safeguarding data at rest. Motivated by the pursuit of enhanced efficiency and robustness, researchers recently have worked on novel designs for symmetric ciphers. A notable example is NIST's call in 2019, which introduced 56 candidates for the standardization of lightweight symmetric ciphers. The evolution of these designs inevitably leads to the emergence of new attack vectors, giving cryptanalysts two primary objectives: crafting specialized methods to break novel designs, and developing automated frameworks for fast blackbox analysis of symmetric ciphers to uncover possible weaknesses. This thesis focuses on the latter aspect, drawing inspiration from Aron Gohr's pioneering work presented at CRYPTO 2019. Gohr demonstrated an attack on the SPECK cipher improving the existing state of the art, employing neural networks with minimal prior knowledge on the cipher structure. Expanding Gohr's contributions, we first analyze what we can expect from neural networks in symmetric cryptanalysis. Subsequently, we analyze why Gohr's approach excelled in the case of the SPECK cipher but encountered limitations with other designs. This investigation results in the formulation of a comprehensive framework for analyzing symmetric ciphers in the context of differential cryptanalysis by means of neural networks. T
- **知识库审校注记**：已核验元数据与技术摘要（PORTO@Iris, 2024），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_264_rossi2024_auto_diff`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`1.678s`（命令：`symagent repro-paper openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers`）。
- **实测核心指标**：
  - `present_3r_auto_weight`: `8.0`
  - `present_3r_status`: `optimal`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers
symagent repro-paper openalex-automatic-differential-cryptanalysis-of-symmetric-ciphers --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
