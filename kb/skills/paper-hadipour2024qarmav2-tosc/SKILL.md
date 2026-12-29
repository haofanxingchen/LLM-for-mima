---
name: paper-hadipour2024qarmav2-tosc
description: "Paper reproduction playbook for Hosein Hadipour, Yosuke Todo (2024, hadipour2024qarmav2-tosc) - Cryptanalysis of QARMAv2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, QARMAV2, QARMA64, impossible-differential, hadipour2024qarmav2-tosc]
---

# 论文复现指南：Cryptanalysis of QARMAv2（2024）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Yosuke Todo, *"Cryptanalysis of QARMAv2"*（ToSC 2024(1)，2024；库内 slug `hadipour2024qarmav2-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.188-213
- **关联算法**：`qarmav2`, `qarma64`｜分类：`impossible-differential`。
- **严格边界**：ToSC 2024 QARMAv2/QARMA64 roundtrip & impossible-differential proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents the first third-party impossible-differential, zero-correlation, and integral cryptanalysis of QARMAv2-64 and QARMAv2-128, establishing key-recovery bounds on up to 11/12-round reduced instances.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hadipour2024qarmav2_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.551s`（命令：`symagent repro-paper hadipour2024qarmav2-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `hadipour2024qarmav2-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Hadipour-Todo QARMAv2 cryptanalysis: QARMA64 exact roundtrip & 4r impossible-differential proof verified`
  - `metrics`: `{'qarma_rt': True, 'id_proof_verified': True}`

## 4. 复现注意事项与易错陷阱
- QARMAv2-64 采用全新 4-bit S 盒、4×4 近 MDS 矩阵与双分支 Tweak 置换，单密钥与相关 Tweak 安全界需分别评估。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadipour2024qarmav2-tosc
symagent repro-paper hadipour2024qarmav2-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
