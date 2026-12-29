---
name: paper-dunkelman2023acpkm-tosc
description: "Paper reproduction playbook for Orr Dunkelman, Shibam Ghosh, Eran Lambooij (2023, dunkelman2023acpkm-tosc) - Attacking the IETF/ISO Standard for Internal Re-keying CTR-ACPKM"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KUZNYECHIK, MAGMA, AES-CTR, mode-cryptanalysis, dunkelman2023acpkm-tosc]
---

# 论文复现指南：Attacking the IETF/ISO Standard for Internal Re-keying CTR-ACPKM（2023）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Shibam Ghosh, Eran Lambooij, *"Attacking the IETF/ISO Standard for Internal Re-keying CTR-ACPKM"*（ToSC 2023(1)，2023；库内 slug `dunkelman2023acpkm-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i1.41-66
- **关联算法**：`kuznyechik`, `magma`, `aes-ctr`｜分类：`mode-cryptanalysis`。
- **严格边界**：ToSC 2023 CTR-ACPKM internal re-keying entropy contraction & 3-KDF audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exposes state-entropy loss and distinguishing vulnerabilities in the RFC 8645 / ISO/IEC 10116 CTR-ACPKM internal re-keying mode deployed with GOST Magma and Kuznyechik.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_dunkelman2023acpkm_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.06s`（命令：`symagent repro-paper dunkelman2023acpkm-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `dunkelman2023acpkm-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Dunkelman et al. CTR-ACPKM entropy loss (256 -> 168 -> 125 states) & 3-KDF separation verified`
  - `metrics`: `{'iter0_states': 256, 'iter1_states': 168, 'iter2_states': 125, 'kdfs_distinct': True}`

## 4. 复现注意事项与易错陷阱
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2023acpkm-tosc
symagent repro-paper dunkelman2023acpkm-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
