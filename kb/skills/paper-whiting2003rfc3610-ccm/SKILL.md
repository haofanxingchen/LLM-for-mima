---
name: paper-whiting2003rfc3610-ccm
description: "Paper reproduction playbook for Doug Whiting, Russ Housley, Niels Ferguson (2003, whiting2003rfc3610-ccm) - Counter with CBC-MAC (CCM) (RFC 3610)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CCM, AES-256-CCM, aead-standard, whiting2003rfc3610-ccm]
---

# 论文复现指南：Counter with CBC-MAC (CCM) (RFC 3610)（2003）

## 1. 论文信息与边界声明
- **论文**：Doug Whiting, Russ Housley, Niels Ferguson, *"Counter with CBC-MAC (CCM) (RFC 3610)"*（IETF RFC 3610，2003；库内 slug `whiting2003rfc3610-ccm`）。
- **原始链接**：https://doi.org/10.17487/RFC3610
- **关联算法**：`aes-ccm`, `aes-256-ccm`｜分类：`aead-standard`。
- **严格边界**：验证 RFC 3610 AES-256-CCM 认证加密往返与单比特标签篡改严格拒绝。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Defines the RFC 3610 Counter with CBC-MAC (CCM) generic authenticated encryption algorithm for 128-bit block ciphers including AES-128/192/256 with configurable nonce and tag lengths.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_whiting2003rfc3610`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper whiting2003rfc3610-ccm`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_ccm_roundtrip_and_tamper_reject`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38C / RFC 3610 AES-256-CCM 需提前获知消息全长以编码 B0 标志字节，单密钥下受 2^64 块 CBC-MAC 碰撞界约束且严禁重用 Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper whiting2003rfc3610-ccm
symagent repro-paper whiting2003rfc3610-ccm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
