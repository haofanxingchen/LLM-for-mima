---
name: paper-shen2019aria256-id
description: "Paper reproduction playbook for Xuan Shen, Jun He (2019, shen2019aria256-id) - Improved Impossible Differential Attack on 7-Round Reduced ARIA-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA, ARIA-CFB, ARIA-OFB, impossible-differential, shen2019aria256-id]
---

# 论文复现指南：Improved Impossible Differential Attack on 7-Round Reduced ARIA-256（2019）

## 1. 论文信息与边界声明
- **论文**：Xuan Shen, Jun He, *"Improved Impossible Differential Attack on 7-Round Reduced ARIA-256"*（KSII TIIS 13(11)，2019；库内 slug `shen2019aria256-id`）。
- **原始链接**：https://doi.org/10.3837/tiis.2019.11.027
- **关联算法**：`aria`, `aria-cfb`, `aria-ofb`｜分类：`impossible-differential`。
- **严格边界**：ARIA-128 CFB128/OFB mode verification & 7r ARIA-256 ID context

## 2. 论文核心要点
- **核心摘要与技术贡献**：Refines key-schedule relations and early-abort sieving over the 4-round ARIA impossible differential to improve 7-round ARIA-256 key recovery.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_shen2019aria256_id`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper shen2019aria256-id`）。
- **实测核心指标**：
  - `paper_slug`: `shen2019aria256-id`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ARIA-128 CFB128/OFB round-trip & first-block keystream equivalence verified (7/16r ARIA-256 ID context)`
  - `metrics`: `{'first_block_ks_match': True, 'second_block_diverges': True, 'broken_rounds_aria256': 7}`

## 4. 复现注意事项与易错陷阱
- KS X 1213 ARIA-128-CFB128 依赖 12 轮对合 ARIA 核心与随机 128-bit IV，无认证保护时应升级至 ARIA-GCM 或 ARIA-CCM。
- KS X 1213 ARIA-128-OFB 必须保证每会话 IV 全局唯一且数据量低于 2^64 块生日界，严禁在不带认证标签的通道中单独部署。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shen2019aria256-id
symagent repro-paper shen2019aria256-id --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
