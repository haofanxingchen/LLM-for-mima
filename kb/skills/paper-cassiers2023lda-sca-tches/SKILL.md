---
name: paper-cassiers2023lda-sca-tches
description: "Paper reproduction playbook for Gaëtan Cassiers, Henri Devillez, François-Xavier Standaert, Balazs Udvarhelyi (2023, cassiers2023lda-sca-tches) - Efficient Regression-Based Linear Discriminant Analysis for Side-Channel Security Evaluations: Towards Analytical Attacks against 32-bit Implementations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ISAP, AES, side-channel-lda, cassiers2023lda-sca-tches]
---

# 论文复现指南：Efficient Regression-Based Linear Discriminant Analysis for Side-Channel Security Evaluations: Towards Analytical Attacks against 32-bit Implementations（2023）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Cassiers, Henri Devillez, François-Xavier Standaert, Balazs Udvarhelyi, *"Efficient Regression-Based Linear Discriminant Analysis for Side-Channel Security Evaluations: Towards Analytical Attacks against 32-bit Implementations"*（IACR TCHES 2023(3)，2023；库内 slug `cassiers2023lda-sca-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i3.270-293
- **关联算法**：`ascon`, `isap`, `aes`｜分类：`side-channel-lda`。
- **严格边界**：在含噪汉明重量模型下量化 Fisher 线性判别分析（LDA）投影信噪比分离度（SNR > 80）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines regression-based linear discriminant analysis with soft analytical side-channel attacks (SASCA) to evaluate physical security of 32-bit software Ascon and ISAP implementations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_cassiers2023lda_sca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cassiers2023lda-sca-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `fisher_lda_snr`: `154.15`

## 4. 复现注意事项与易错陷阱
- ISAP-A-128a 使用逐比特海绵重密钥化（ISAP-RK，每比特 1 轮 Ascon-p）限制单次会话密钥数据量以抗 DPA/故障攻击；不能直接把标准多数据块 Ascon 攻击搬运到 ISAP。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cassiers2023lda-sca-tches
symagent repro-paper cassiers2023lda-sca-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
