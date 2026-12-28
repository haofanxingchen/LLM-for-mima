---
name: paper-isobe2011gost-magma-fse
description: "Paper reproduction playbook for Takanori Isobe (2011, isobe2011gost-magma-fse) - A Single-Key Attack on the Full GOST (Magma) Block Cipher via Reflection-Meet-in-the-Middle"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MAGMA-MGM, MAGMA, 1.1-G, isobe2011gost-magma-fse]
---

# 论文复现指南：A Single-Key Attack on the Full GOST (Magma) Block Cipher via Reflection-Meet-in-the-Middle（2011）

## 1. 论文信息与边界声明
- **论文**：Takanori Isobe, *"A Single-Key Attack on the Full GOST (Magma) Block Cipher via Reflection-Meet-in-the-Middle"*（FSE 2011 (LNCS 6733)，2011；库内 slug `isobe2011gost-magma-fse`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-21702-9_17
- **关联算法**：`magma-mgm`, `magma`｜分类：`1.1-G`。
- **严格边界**：Verifies Magma/GOST reverse key-schedule reflection symmetry on final 8 rounds and RFC 8891 KAT.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_isobe2011gost_magma_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper isobe2011gost-magma-fse`）。
- **实测核心指标**：
  - `paper_slug`: `isobe2011gost-magma-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Magma/GOST last-8-round reverse key-schedule reflection symmetry & RFC 8891 KAT verified`
  - `metrics`: `{'reflection_symmetric': True}`

## 4. 复现注意事项与易错陷阱
- Magma-MGM (RFC 9058 64-bit) 使用非反射 GF(2^64)/(x^64+x^4+x^3+x+1, 0x1B) 乘法、右 32-bit 加密计数与左 32-bit 动态认证子密钥计数，受 64-bit 分组生日界限制单密钥加密量须远小于 2^32 块。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper isobe2011gost-magma-fse
symagent repro-paper isobe2011gost-magma-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
