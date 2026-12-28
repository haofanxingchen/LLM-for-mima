---
name: paper-ferguson1999-twofish
description: "Paper reproduction playbook for Niels Ferguson, Bruce Schneier, John Kelsey, Doug Whiting, David Wagner (1999, ferguson1999twofish-cryptanalysis) - Improved Cryptanalysis of Twofish"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TWOFISH, 1.1-A, ferguson1999twofish-cryptanalysis]
---

# 论文复现指南：Improved Cryptanalysis of Twofish（1999）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, Bruce Schneier, John Kelsey, Doug Whiting, David Wagner, *"Improved Cryptanalysis of Twofish"*（Twofish Technical Report #5 (1999) / Lucks FSE 2000，1999；库内 slug `ferguson1999twofish-cryptanalysis`）。
- **原始链接**：https://www.schneier.com/academic/paperfiles/paper-twofish-tr5.pdf
- **关联算法**：`twofish`｜分类：`1.1/A`。
- **严格边界**：严格边界：验证 Twofish-128 全零官方测试向量双向一致性，不含 8 轮 2^120 不可能差分密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates Twofish against impossible differential and truncated differential attacks, establishing the single-key 8/16-round impossible differential / truncated differential frontier (with 6-round distinguisher).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_533_ferguson1999_twofish`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper ferguson1999twofish-cryptanalysis`）。
- **实测核心指标**：
  - `twofish128_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ferguson1999twofish-cryptanalysis
symagent repro-paper ferguson1999twofish-cryptanalysis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
