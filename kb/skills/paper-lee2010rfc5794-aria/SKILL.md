---
name: paper-lee2010rfc5794-aria
description: "Paper reproduction playbook for Jungkeun Lee, Donghoon Chang, Daesung Kwon (2010, lee2010rfc5794-aria) - A Description of the ARIA Encryption Algorithm (IETF RFC 5794 / KS X 1213)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA-CMAC, ARIA-GCM, ARIA, 1.2-B, lee2010rfc5794-aria]
---

# 论文复现指南：A Description of the ARIA Encryption Algorithm (IETF RFC 5794 / KS X 1213)（2010）

## 1. 论文信息与边界声明
- **论文**：Jungkeun Lee, Donghoon Chang, Daesung Kwon, *"A Description of the ARIA Encryption Algorithm (IETF RFC 5794 / KS X 1213)"*（IETF RFC 5794，2010；库内 slug `lee2010rfc5794-aria`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc5794
- **关联算法**：`aria-cmac`, `aria-gcm`, `aria`｜分类：`1.2-B`。
- **严格边界**：Verifies ARIA-128-CMAC empty and 16-byte vectors over RFC 5794 ARIA.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_lee2010rfc5794_aria`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper lee2010rfc5794-aria`）。
- **实测核心指标**：
  - `paper_slug`: `lee2010rfc5794-aria`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 5794 ARIA-128-CMAC verified across empty & 16B vectors`
  - `metrics`: `{'empty_tag': '67a59b2eb6f1fcbe11d03b919ce21d74'}`

## 4. 复现注意事项与易错陷阱
- ARIA-CMAC (KS X 1213 / RFC 5794) 底层 ARIA 为 12/14/16 轮对合 SPN（奇偶轮使用不同 S 盒层 SL1/SL2），CMAC 校验须确保底层块加密精确匹配 RFC 5794 向量。
- ARIA-GCM (RFC 6209) 结合韩国标准 12 轮对合 SPN（BN=8 16×16 矩阵）与 GF(2^128) GHASH，实现时须确保 ARIA 密钥调度 W0..W3 旋转偏移与官方 RFC 5794 逐比特一致。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lee2010rfc5794-aria
symagent repro-paper lee2010rfc5794-aria --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
