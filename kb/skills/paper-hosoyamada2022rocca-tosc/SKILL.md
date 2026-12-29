---
name: paper-hosoyamada2022rocca-tosc
description: "Paper reproduction playbook for Akinori Hosoyamada, Akiko Inoue, Ryoma Ito, Tetsu Iwata, Kazuhiko Minematsu, Ferdinand Sibleyras, Yosuke Todo (2022, hosoyamada2022rocca-tosc) - Cryptanalysis of Rocca and Feasibility of Its Security Claim"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROCCA-S, AEGIS, aead-state-cryptanalysis, hosoyamada2022rocca-tosc]
---

# 论文复现指南：Cryptanalysis of Rocca and Feasibility of Its Security Claim（2022）

## 1. 论文信息与边界声明
- **论文**：Akinori Hosoyamada, Akiko Inoue, Ryoma Ito, Tetsu Iwata, Kazuhiko Minematsu, Ferdinand Sibleyras, Yosuke Todo, *"Cryptanalysis of Rocca and Feasibility of Its Security Claim"*（IACR ToSC 2022(3)，2022；库内 slug `hosoyamada2022rocca-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i3.123-151
- **关联算法**：`rocca-s`, `aegis`｜分类：`aead-state-cryptanalysis`。
- **严格边界**：追踪 8 块 Rocca AES-NI 状态环全扩散最小轮数并对比加固后 Rocca-S 的 16 轮初始化边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Performs comprehensive cryptanalysis of the 6G AES-NI authenticated encryption scheme Rocca, uncovering key-recovery and state-recovery vulnerabilities that motivated the redesigned Rocca-S.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_hosoyamada2022rocca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hosoyamada2022rocca-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `blocks_in_rocca_state`: `8`
  - `min_rounds_to_full_block_diffusion`: `5`
  - `rocca_s_init_rounds`: `16`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hosoyamada2022rocca-tosc
symagent repro-paper hosoyamada2022rocca-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
