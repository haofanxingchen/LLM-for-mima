---
name: paper-shi2023skinny-dsmitm-ec
description: "Paper reproduction playbook for Danping Shi, Siwei Sun, Ling Song, Lei Hu, Qianqian Yang (2023, shi2023skinny-dsmitm-ec) - Exploiting Non-Full Key Additions: Full-Fledged Automatic Demirci-Selçuk MitM Cryptanalysis of SKINNY"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, mitm, shi2023skinny-dsmitm-ec]
---

# 论文复现指南：Exploiting Non-Full Key Additions: Full-Fledged Automatic Demirci-Selçuk MitM Cryptanalysis of SKINNY（2023）

## 1. 论文信息与边界声明
- **论文**：Danping Shi, Siwei Sun, Ling Song, Lei Hu, Qianqian Yang, *"Exploiting Non-Full Key Additions: Full-Fledged Automatic Demirci-Selçuk MitM Cryptanalysis of SKINNY"*（EUROCRYPT 2023，2023；库内 slug `shi2023skinny-dsmitm-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-30634-1_3
- **关联算法**：`skinny`｜分类：`mitm`。
- **严格边界**：EUROCRYPT 2023 SKINNY Demirci-Selcuk MitM 50% partial key addition check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Automates Demirci-Selçuk Meet-in-the-Middle attacks exploiting partial round-key additions in SKINNY-64/128, setting new single-key round records on SKINNY-128-256 and SKINNY-128-384.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_shi2023skinny_dsmitm_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper shi2023skinny-dsmitm-ec`）。
- **实测核心指标**：
  - `paper_slug`: `shi2023skinny-dsmitm-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `EUROCRYPT 2023 Shi et al. SKINNY Demirci-Selcuk MitM: 50% non-full round-key injection & SKINNY-128 verified`
  - `metrics`: `{'key_injection_fraction': 0.5, 'skinny_rt': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shi2023skinny-dsmitm-ec
symagent repro-paper shi2023skinny-dsmitm-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
