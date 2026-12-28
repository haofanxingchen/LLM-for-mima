---
name: paper-yang2021rfc8998-sm4-tls13
description: "Paper reproduction playbook for Paul Yang (2021, yang2021rfc8998-sm4-tls13) - ShangMi (SM) Cipher Suites for TLS 1.3: SM4-GCM, SM4-CCM, and HMAC-SM3 (RFC 8998)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CCM, SM4-GCM, HMAC-SM3, SM4, SM3, 1.2-A, yang2021rfc8998-sm4-tls13]
---

# 论文复现指南：ShangMi (SM) Cipher Suites for TLS 1.3: SM4-GCM, SM4-CCM, and HMAC-SM3 (RFC 8998)（2021）

## 1. 论文信息与边界声明
- **论文**：Paul Yang, *"ShangMi (SM) Cipher Suites for TLS 1.3: SM4-GCM, SM4-CCM, and HMAC-SM3 (RFC 8998)"*（IETF RFC 8998，2021；库内 slug `yang2021rfc8998-sm4-tls13`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc8998
- **关联算法**：`sm4-ccm`, `sm4-gcm`, `hmac-sm3`, `sm4`, `sm3`｜分类：`1.2-A`。
- **严格边界**：Verifies RFC 8998 TLS_SM4_CCM_SM3 AEAD round-trip and paired HMAC-SM3 authentication.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_yang2021rfc8998_sm4_tls13`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper yang2021rfc8998-sm4-tls13`）。
- **实测核心指标**：
  - `paper_slug`: `yang2021rfc8998-sm4-tls13`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 8998 TLS_SM4_CCM_SM3 AEAD + HMAC-SM3 suite verified`
  - `metrics`: `{'sm4_ccm_ct_len': 32, 'hmac_sm3_hex_prefix': '3ac2bfa9a4d006ce'}`

## 4. 复现注意事项与易错陷阱
- SM4-CCM (RFC 8998 TLS_SM4_CCM_SM3) 采用 12 字节 Nonce（L=3）与 16 字节标签，先对明文与 AAD 计算 CBC-MAC 再以 S_0 掩码保护标签；须防止 Nonce 重复且解密校验失败前严禁泄露明文。
- HMAC-SM3 (RFC 8998 / GB/T 32905-2016) 块长 B=64 字节、输出 32 字节；超长密钥先经 SM3 压缩至 32B，且纯 Python 实现应校验大端序消息扩展与 P0/P1 置换位偏移。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2021rfc8998-sm4-tls13
symagent repro-paper yang2021rfc8998-sm4-tls13 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
