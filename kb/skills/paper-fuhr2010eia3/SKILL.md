---
name: paper-fuhr2010eia3
description: "Paper reproduction playbook for Thomas Fuhr, Henri Gilbert, Jean-René Reinhard, Marion Videau (2010, fuhr2010eia3) - A Forgery Attack on the Candidate LTE Integrity Algorithm 128-EIA3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-EIA3, ZUC, mac-telecom, fuhr2010eia3]
---

# 论文复现指南：A Forgery Attack on the Candidate LTE Integrity Algorithm 128-EIA3（2010）

## 1. 论文信息与边界声明
- **论文**：Thomas Fuhr, Henri Gilbert, Jean-René Reinhard, Marion Videau, *"A Forgery Attack on the Candidate LTE Integrity Algorithm 128-EIA3"*（IACR ePrint 2010/618，2010；库内 slug `fuhr2010eia3`）。
- **原始链接**：https://eprint.iacr.org/2010/618
- **关联算法**：`zuc-eia3`, `zuc`｜分类：`mac-telecom`。
- **严格边界**：3GPP 128-EIA3 ZUC universal-hash linearity & TS 35.223 TS1 verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates key-recovery and universal forgery weaknesses in the original candidate LTE integrity algorithm 128-EIA3 based on ZUC v1.4, motivating the strengthened ZUC v1.6 finalization adopted in 3GPP TS 35.221.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_fuhr2010eia3`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper fuhr2010eia3`）。
- **实测核心指标**：
  - `paper_slug`: `fuhr2010eia3`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `128-EIA3 ZUC universal-hash linearity verified under fixed IV (m1^m2^m0 relation) + TS 35.223 TS1 exact`
  - `metrics`: `{'ts1_mac': 'c8a9595e', 'fixed_iv_xor_linearity': True, 'tag_bits': 32}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.221/35.223 128-EIA3 (5G 128-NIA3) 为逐比特泛哈希 MAC：同一 (COUNT, BEARER, DIRECTION) IV 下消息异或呈线性（T(m1⊕m2)=T(m1)⊕T(m2)⊕T(0)），且必须使用 ZUC v1.6 及严格唯一的 32-bit COUNT。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper fuhr2010eia3
symagent repro-paper fuhr2010eia3 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
