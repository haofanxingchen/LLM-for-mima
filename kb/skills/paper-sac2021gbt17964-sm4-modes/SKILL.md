---
name: paper-sac2021gbt17964-sm4-modes
description: "Paper reproduction playbook for SAC / TC260 National Cryptography Standardization Technical Committee (2021, sac2021gbt17964-sm4-modes) - GB/T 17964-2021: Information Security Technology — Modes of Operation for SM4 Block Cipher (CBC, CTR, OFB, CFB)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CBC, SM4-CTR, SM4-OFB, block-mode, sac2021gbt17964-sm4-modes]
---

# 论文复现指南：GB/T 17964-2021: Information Security Technology — Modes of Operation for SM4 Block Cipher (CBC, CTR, OFB, CFB)（2021）

## 1. 论文信息与边界声明
- **论文**：SAC / TC260 National Cryptography Standardization Technical Committee, *"GB/T 17964-2021: Information Security Technology — Modes of Operation for SM4 Block Cipher (CBC, CTR, OFB, CFB)"*（National Standard GB/T 17964-2021，2021；库内 slug `sac2021gbt17964-sm4-modes`）。
- **原始链接**：https://openstd.samr.gov.cn/bzgk/gb/newGbInfo?hcno=gbt17964-2021
- **关联算法**：`sm4-cbc`, `sm4-ctr`, `sm4-ofb`｜分类：`block-mode`。
- **严格边界**：GB/T 17964 SM4 CBC/CTR/OFB OpenSSL cross-check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_sac2021gbt17964_sm4_modes`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper sac2021gbt17964-sm4-modes`）。
- **实测核心指标**：
  - `paper_slug`: `sac2021gbt17964-sm4-modes`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `GB/T 17964 SM4-CBC, SM4-CTR, SM4-OFB cross-verified bit-exact vs OpenSSL/cryptography`
  - `metrics`: `{'modes_verified': 3}`

## 4. 复现注意事项与易错陷阱
- SM4-CBC (GB/T 17964-2021) 同理面临未认证填充预言机与可预测 IV 选择明文区分风险，国密 TLS 1.3 (RFC 8998) 已全面转向 SM4-GCM / SM4-CCM。
- SM4-CTR (GB/T 17964-2021) 需采用严格递增且全局唯一的 128-bit 初始计数器，并结合 SM4-GMAC 或 HMAC-SM3 消除线性篡改。
- SM4-OFB (GB/T 17964-2021) 为纯同步流模式，IV 重用会立刻暴露双密文异或且无任何完整性检测，多会话加密量须严控在 2^64 分组生日界以内。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sac2021gbt17964-sm4-modes
symagent repro-paper sac2021gbt17964-sm4-modes --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
