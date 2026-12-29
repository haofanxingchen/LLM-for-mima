---
name: paper-nist2008fips198-1-hmac
description: "Paper reproduction playbook for National Institute of Standards and Technology (NIST) (2008, nist2008fips198-1-hmac) - NIST FIPS PUB 198-1: The Keyed-Hash Message Authentication Code (HMAC Standard Including SHA-224)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA224, HMAC-SHA256, mac-mode, nist2008fips198-1-hmac]
---

# 论文复现指南：NIST FIPS PUB 198-1: The Keyed-Hash Message Authentication Code (HMAC Standard Including SHA-224)（2008）

## 1. 论文信息与边界声明
- **论文**：National Institute of Standards and Technology (NIST), *"NIST FIPS PUB 198-1: The Keyed-Hash Message Authentication Code (HMAC Standard Including SHA-224)"*（NIST FIPS PUB 198-1，2008；库内 slug `nist2008fips198-1-hmac`）。
- **原始链接**：https://doi.org/10.6028/NIST.FIPS.198-1
- **关联算法**：`hmac-sha224`, `hmac-sha256`｜分类：`mac-mode`。
- **严格边界**：FIPS 198-1 / RFC 4231 HMAC-SHA-224 TC1/TC2

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_nist2008fips198_1_hmac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper nist2008fips198-1-hmac`）。
- **实测核心指标**：
  - `paper_slug`: `nist2008fips198-1-hmac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FIPS 198-1 / RFC 4231 HMAC-SHA-224 TC1 & TC2 verified bit-exact`
  - `metrics`: `{'tc1': '896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22'}`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA-224 (RFC 4231) 块长为 64 字节（输出 28 字节），长度大于 64B 的密钥须先取 SHA-224 摘要再零填充，从而形成超长密钥等价类。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nist2008fips198-1-hmac
symagent repro-paper nist2008fips198-1-hmac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
