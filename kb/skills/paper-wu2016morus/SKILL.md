---
name: paper-wu2016morus
description: "Paper reproduction playbook for Hongjun Wu, Tao Huang (2016, wu2016morus) - The Authenticated Cipher MORUS (v2)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MORUS, aead-caesar, wu2016morus]
---

# 论文复现指南：The Authenticated Cipher MORUS (v2)（2016）

## 1. 论文信息与边界声明
- **论文**：Hongjun Wu, Tao Huang, *"The Authenticated Cipher MORUS (v2)"*（CAESAR Finalist Specification (v2)，2016；库内 slug `wu2016morus`）。
- **原始链接**：https://competitions.cr.yp.to/round3/morusv2.pdf
- **关联算法**：`morus`｜分类：`aead/caesar`。
- **严格边界**：MORUS-1280-128 and MORUS-1280-256 roundtrip, key-size separation, and tag forgery rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies MORUS-640 and MORUS-1280 (128-bit and 256-bit keys), a high-throughput SIMD-friendly authenticated encryption design reaching the CAESAR Finalist round.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_wu2016morus`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper wu2016morus`）。
- **实测核心指标**：
  - `morus_1280_128_ok`: `True`
  - `morus_1280_256_ok`: `True`
  - `tamper_rejected`: `True`
  - `tag_256_hex`: `db43aa0b220ec32f277412d33a2a9f3a`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MORUS-1280 的全轮线性相关 2^-76（Ashur et al. ASIACRYPT 2018）仅破坏 MORUS-1280-256 的 256 位安全宣称（T=D=2^152 < 2^256），并未在 128 位安全界下攻破 MORUS-1280-128。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2016morus
symagent repro-paper wu2016morus --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
