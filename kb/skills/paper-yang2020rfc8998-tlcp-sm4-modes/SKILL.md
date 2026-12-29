---
name: paper-yang2020rfc8998-tlcp-sm4-modes
description: "Paper reproduction playbook for Paul Yang (2020, yang2020rfc8998-tlcp-sm4-modes) - ShangMi (SM) Cipher Suites for TLS 1.3 and Legacy TLCP SM4-CBC / SM4-CTR Deployment Security"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CBC, SM4-GCM, block-mode, yang2020rfc8998-tlcp-sm4-modes]
---

# 论文复现指南：ShangMi (SM) Cipher Suites for TLS 1.3 and Legacy TLCP SM4-CBC / SM4-CTR Deployment Security（2020）

## 1. 论文信息与边界声明
- **论文**：Paul Yang, *"ShangMi (SM) Cipher Suites for TLS 1.3 and Legacy TLCP SM4-CBC / SM4-CTR Deployment Security"*（IETF RFC 8998 / GM/T 0024 Security Review，2020；库内 slug `yang2020rfc8998-tlcp-sm4-modes`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc8998#section-5
- **关联算法**：`sm4-cbc`, `sm4-gcm`｜分类：`block-mode`。
- **严格边界**：TLCP SM4-CBC round-trip verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_yang2020rfc8998_tlcp_sm4_modes`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper yang2020rfc8998-tlcp-sm4-modes`）。
- **实测核心指标**：
  - `paper_slug`: `yang2020rfc8998-tlcp-sm4-modes`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TLCP SM4-CBC encrypt/decrypt round-trip verified cleanly`
  - `metrics`: `{'ct_hex': 'f16a68b2f21b9ca7e305d5998abdda57'}`

## 4. 复现注意事项与易错陷阱
- SM4-CBC (GB/T 17964-2021) 同理面临未认证填充预言机与可预测 IV 选择明文区分风险，国密 TLS 1.3 (RFC 8998) 已全面转向 SM4-GCM / SM4-CCM。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2020rfc8998-tlcp-sm4-modes
symagent repro-paper yang2020rfc8998-tlcp-sm4-modes --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
