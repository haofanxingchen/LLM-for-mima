---
name: paper-mcgrew2006rfc4543-gmac
description: "Paper reproduction playbook for David McGrew, John Viega (2006, mcgrew2006rfc4543-gmac) - The Use of Galois Message Authentication Code (GMAC) in IPsec ESP and AH (RFC 4543)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-GMAC, 1.3-K, mcgrew2006rfc4543-gmac]
---

# 论文复现指南：The Use of Galois Message Authentication Code (GMAC) in IPsec ESP and AH (RFC 4543)（2006）

## 1. 论文信息与边界声明
- **论文**：David McGrew, John Viega, *"The Use of Galois Message Authentication Code (GMAC) in IPsec ESP and AH (RFC 4543)"*（IETF RFC 4543，2006；库内 slug `mcgrew2006rfc4543-gmac`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc4543
- **关联算法**：`aes-gmac`｜分类：`1.3-K`。
- **严格边界**：Cross-verifies pure-Python AES-GMAC against PyCryptodome AES-GCM AAD-only mode on empty and multi-block AAD.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies AES-GMAC as a high-speed standalone Galois message authentication mode for IPsec ESP and AH.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_mcgrew2006rfc4543_gmac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.021s`（命令：`symagent repro-paper mcgrew2006rfc4543-gmac`）。
- **实测核心指标**：
  - `aad_tag_match`: `True`
  - `empty_tag_match`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-GMAC (SP 800-38D / RFC 4543) 本质为明文为空的 AES-GCM，严格要求 Nonce 全局唯一（重用即遭 Joux 2006 GF(2^128) 多项式求根恢复 H 并任意伪造），且截短标签会显著放大弱子群风险。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mcgrew2006rfc4543-gmac
symagent repro-paper mcgrew2006rfc4543-gmac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
