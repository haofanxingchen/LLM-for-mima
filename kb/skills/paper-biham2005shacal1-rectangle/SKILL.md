---
name: paper-biham2005shacal1-rectangle
description: "Paper reproduction playbook for Eli Biham, Orr Dunkelman, Nathan Keller (2005, biham2005shacal1-rectangle) - Related-Key Boomerang and Rectangle Attacks on Reduced-Round SHACAL-1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHACAL1, 1.1-A, biham2005shacal1-rectangle]
---

# 论文复现指南：Related-Key Boomerang and Rectangle Attacks on Reduced-Round SHACAL-1（2005）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Orr Dunkelman, Nathan Keller, *"Related-Key Boomerang and Rectangle Attacks on Reduced-Round SHACAL-1"*（FSE 2005 / LNCS 3557，2005；库内 slug `biham2005shacal1-rectangle`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-31815-6_12
- **关联算法**：`shacal1`｜分类：`1.1-A`。
- **严格边界**：Verifies exact GF(2) linearity of SHACAL-1's 80-step key expansion underlying Biham-Dunkelman-Keller related-key rectangle trails.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exploits SHACAL-1's linear GF(2) message/key expansion to mount related-key rectangle attacks reaching 70/80 rounds and single-key rectangle attacks reaching 49/80 rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_biham2005shacal1_rectangle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper biham2005shacal1-rectangle`）。
- **实测核心指标**：
  - `key_schedule_steps`: `80`
  - `strictly_gf2_linear_all_80`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHACAL-1 (NESSIE) 直接复用无前馈的 80 步 SHA-1 压缩函数，其纯 GF(2) 线性密钥扩展导致相关密钥矩形攻击可达 70/80 步，而单密钥安全界停留在 49/80 步。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham2005shacal1-rectangle
symagent repro-paper biham2005shacal1-rectangle --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
