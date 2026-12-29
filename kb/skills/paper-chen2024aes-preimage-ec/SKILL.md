---
name: paper-chen2024aes-preimage-ec
description: "Paper reproduction playbook for Shiyao Chen, Jian Guo, Eik List, Danping Shi, Tianyu Zhang (2024, chen2024aes-preimage-ec) - Diving Deep into the Preimage Security of AES-like Hashing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, WHIRLPOOL, GROSTL, mitm-preimage, chen2024aes-preimage-ec]
---

# 论文复现指南：Diving Deep into the Preimage Security of AES-like Hashing（2024）

## 1. 论文信息与边界声明
- **论文**：Shiyao Chen, Jian Guo, Eik List, Danping Shi, Tianyu Zhang, *"Diving Deep into the Preimage Security of AES-like Hashing"*（EUROCRYPT 2024，2024；库内 slug `chen2024aes-preimage-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58716-0_14
- **关联算法**：`aes`, `whirlpool`, `grostl`｜分类：`mitm-preimage`。
- **严格边界**：验证 AES-like Davies-Meyer 压缩函数单字节单轮列解耦（4 字节活性）与 4 轮前馈雪崩。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Refines MILP-aided meet-in-the-middle preimage attacks on Davies-Meyer and Miyaguchi-Preneel AES-like hash functions, advancing reduced-round preimage complexities on AES, Whirlpool, and Grøstl.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_chen2024aes_preimage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper chen2024aes-preimage-ec`）。
- **实测核心指标**：
  - `verified`: `True`
  - `dm_4r_1bit_avalanche_hd`: `59`
  - `single_byte_1r_active_column`: `[0, 1, 2, 3]`
  - `mitm_column_decoupling_verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2024aes-preimage-ec
symagent repro-paper chen2024aes-preimage-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
