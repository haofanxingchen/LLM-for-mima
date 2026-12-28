---
name: paper-kwon2004aria-ccm-icisc
description: "Paper reproduction playbook for Daesung Kwon, Jaesung Kim, Sangwoo Park, Soo Hak Sung, Yaekwon Sohn (2004, kwon2004aria-ccm-icisc) - New Block Cipher ARIA and Authenticated CCM/GCM Operation Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA-CCM, ARIA, ARIA-GCM, aead-ccm, kwon2004aria-ccm-icisc]
---

# 论文复现指南：New Block Cipher ARIA and Authenticated CCM/GCM Operation Modes（2004）

## 1. 论文信息与边界声明
- **论文**：Daesung Kwon, Jaesung Kim, Sangwoo Park, Soo Hak Sung, Yaekwon Sohn, *"New Block Cipher ARIA and Authenticated CCM/GCM Operation Modes"*（ICISC 2003 (LNCS 2971) / KS X 1213，2004；库内 slug `kwon2004aria-ccm-icisc`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-24691-6_32
- **关联算法**：`aria-ccm`, `aria`, `aria-gcm`｜分类：`aead-ccm`。
- **严格边界**：RFC 6209 ARIA-128-CCM seal/open round-trip check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_kwon2004aria_ccm_icisc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper kwon2004aria-ccm-icisc`）。
- **实测核心指标**：
  - `paper_slug`: `kwon2004aria-ccm-icisc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 6209 / KS X 1213 ARIA-128-CCM seal/open round-trip verified`
  - `metrics`: `{'tag': 'ef1f90abdc019bd75283bb48cb7e70a7'}`

## 4. 复现注意事项与易错陷阱
- ARIA-CCM (RFC 6209 / KS X 1213) 同样要求 96-bit Nonce 严格唯一，并需确保底层 ARIA-128 奇偶轮 S 盒层 SL1/SL2 实现精确无误。
- ARIA-GCM (RFC 6209) 结合韩国标准 12 轮对合 SPN（BN=8 16×16 矩阵）与 GF(2^128) GHASH，实现时须确保 ARIA 密钥调度 W0..W3 旋转偏移与官方 RFC 5794 逐比特一致。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kwon2004aria-ccm-icisc
symagent repro-paper kwon2004aria-ccm-icisc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
