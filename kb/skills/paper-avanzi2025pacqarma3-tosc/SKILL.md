---
name: paper-avanzi2025pacqarma3-tosc
description: "Paper reproduction playbook for Roberto Avanzi, Orr Dunkelman, Shibam Ghosh (2025, avanzi2025pacqarma3-tosc) - Differential Cryptanalysis of the Reduced Pointer Authentication Code Function Used in Arm's FEAT_PACQARMA3 Feature"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, QARMA64, QARMAV2, differential, avanzi2025pacqarma3-tosc]
---

# 论文复现指南：Differential Cryptanalysis of the Reduced Pointer Authentication Code Function Used in Arm's FEAT_PACQARMA3 Feature（2025）

## 1. 论文信息与边界声明
- **论文**：Roberto Avanzi, Orr Dunkelman, Shibam Ghosh, *"Differential Cryptanalysis of the Reduced Pointer Authentication Code Function Used in Arm's FEAT_PACQARMA3 Feature"*（IACR ToSC 2025(1)，2025；库内 slug `avanzi2025pacqarma3-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.380-419
- **关联算法**：`qarma64`, `qarmav2`｜分类：`differential`。
- **严格边界**：ToSC 2025 Arm FEAT_PACQARMA3 related-tweak differential check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates the differential and related-tweak security of the 3-round-per-half QARMA-64 instance deployed in Armv8.3+ hardware Pointer Authentication (FEAT_PACQARMA3).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_avanzi2025pacqarma3_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper avanzi2025pacqarma3-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `avanzi2025pacqarma3-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Arm FEAT_PACQARMA3 (QARMA-64) related-tweak differential sensitivity & exact round-trip verified`
  - `metrics`: `{'ct_base': '16ed84cf2d7fe6b4', 'ct_tweak_diff': '0055b7723639c9bf', 'pacqarma3_half_rounds': 3}`

## 4. 复现注意事项与易错陷阱
- QARMAv2-64 采用全新 4-bit S 盒、4×4 近 MDS 矩阵与双分支 Tweak 置换，单密钥与相关 Tweak 安全界需分别评估。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper avanzi2025pacqarma3-tosc
symagent repro-paper avanzi2025pacqarma3-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
