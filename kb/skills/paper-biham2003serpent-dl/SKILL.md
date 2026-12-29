---
name: paper-biham2003serpent-dl
description: "Paper reproduction playbook for Eli Biham, Orr Dunkelman, Nathan Keller (2003, biham2003serpent-dl) - Differential-Linear Cryptanalysis of Serpent"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SERPENT, SERPENT-CBC, differential-linear, biham2003serpent-dl]
---

# 论文复现指南：Differential-Linear Cryptanalysis of Serpent（2003）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Orr Dunkelman, Nathan Keller, *"Differential-Linear Cryptanalysis of Serpent"*（FSE 2003，2003；库内 slug `biham2003serpent-dl`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-39887-5_2
- **关联算法**：`serpent`, `serpent-cbc`｜分类：`differential-linear`。
- **严格边界**：FSE 2003 Serpent-128-CBC roundtrip & 4-bit S-box DDT<=4 audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents an enhanced differential-linear framework with 11-round key-recovery attacks on Serpent-128/192/256 and improved 10-round complexities, demonstrating strong security margins for the 32-round AES finalist.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_biham2003serpent_dl`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper biham2003serpent-dl`）。
- **实测核心指标**：
  - `paper_slug`: `biham2003serpent-dl`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FSE 2003 Serpent-128-CBC verified roundtrip & 4-bit S-box DDT<=4 optimal differential-linear base checked`
  - `metrics`: `{'serpent_cbc_rt': True, 'sbox_ddt': 4, 'total_rounds': 32}`

## 4. 复现注意事项与易错陷阱
- Serpent-128-CBC（AES 决赛亚军，32 轮高安全余量比特切片 SPN）具备优异抗差分/线性边界与 128-bit 分组抗 Sweet32 能力，但无认证 CBC 模式必须外配独立 MAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham2003serpent-dl
symagent repro-paper biham2003serpent-dl --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
