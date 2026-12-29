---
name: paper-nandi2009cmac-tight-fse
description: "Paper reproduction playbook for Mridul Nandi (2009, nandi2009cmac-tight-fse) - A Unified Method for Improving PRF Bounds for a Class of Blockcipher-Based MACs (OMAC/CMAC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CMAC-TDES, AES-CMAC, provable-security, nandi2009cmac-tight-fse]
---

# 论文复现指南：A Unified Method for Improving PRF Bounds for a Class of Blockcipher-Based MACs (OMAC/CMAC)（2009）

## 1. 论文信息与边界声明
- **论文**：Mridul Nandi, *"A Unified Method for Improving PRF Bounds for a Class of Blockcipher-Based MACs (OMAC/CMAC)"*（FSE 2009 (LNCS 5665)，2009；库内 slug `nandi2009cmac-tight-fse`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-03317-9_13
- **关联算法**：`cmac-tdes`, `aes-cmac`｜分类：`provable-security`。
- **严格边界**：CMAC-TDES K1/K2 GF(2^64) ambiguity defense

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_nandi2009cmac_tight_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper nandi2009cmac-tight-fse`）。
- **实测核心指标**：
  - `paper_slug`: `nandi2009cmac-tight-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `CMAC-TDES K1/K2 GF(2^64) subkey padding ambiguity defense verified`
  - `metrics`: `{'k1_k2_separated': True}`

## 4. 复现注意事项与易错陷阱
- TDEA-CMAC / 3DES-CMAC (SP 800-38B §D.2) 分组宽仅 64-bit，GF(2^64) 子密钥倍乘常量为 0x1B（非 128-bit 的 0x87），且在 2^32 分组处面临生日碰撞伪造界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nandi2009cmac-tight-fse
symagent repro-paper nandi2009cmac-tight-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
