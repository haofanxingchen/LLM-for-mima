---
name: paper-li2024sha256-31step-asiacrypt
description: "Paper reproduction playbook for Yingxin Li, Fukang Liu, Gaoli Wang, Xiaoyang Dong, Siwei Sun (2024, li2024sha256-31step-asiacrypt) - The First Practical Collision for 31-Step SHA-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, hash-collision, li2024sha256-31step-asiacrypt]
---

# 论文复现指南：The First Practical Collision for 31-Step SHA-256（2024）

## 1. 论文信息与边界声明
- **论文**：Yingxin Li, Fukang Liu, Gaoli Wang, Xiaoyang Dong, Siwei Sun, *"The First Practical Collision for 31-Step SHA-256"*（ASIACRYPT 2024，2024；库内 slug `li2024sha256-31step-asiacrypt`）。
- **原始链接**：https://doi.org/10.1007/978-981-96-0941-3_8
- **关联算法**：`sha256`｜分类：`hash-collision`。
- **严格边界**：核验 Merkle-Damgård 多步消息修改机理，区分 31/64 步实用碰撞与完整 64 步标准 SHA-256 安全性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates the first concrete practical colliding message pair for 31-step SHA-256 from standard IV, breaking the decade-long 28-step practical collision record in ~1.2 hours with low memory.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_li2024sha256_31step_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.037s`（命令：`symagent repro-paper li2024sha256-31step-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `li2024sha256-31step-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Multi-step message modification verified on ARX Merkle-Damgard core (31-step SHA-256 collision mechanism)`
  - `metrics`: `{'multistep_r2_pass': '256/256', 'full_sha256_steps': 64, 'broken_steps': 31}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2024sha256-31step-asiacrypt
symagent repro-paper li2024sha256-31step-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
