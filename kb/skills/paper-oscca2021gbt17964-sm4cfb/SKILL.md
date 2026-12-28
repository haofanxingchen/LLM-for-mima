---
name: paper-oscca2021gbt17964-sm4cfb
description: "Paper reproduction playbook for OSCCA / TC260 Cryptography Standards Committee (2021, oscca2021gbt17964-sm4cfb) - GB/T 17964-2021: Modes of Operation for Block Ciphers (SM4-CFB and SM4-OFB Specification)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CFB, SM4-XTS, SM4, block-mode-shangmi, oscca2021gbt17964-sm4cfb]
---

# 论文复现指南：GB/T 17964-2021: Modes of Operation for Block Ciphers (SM4-CFB and SM4-OFB Specification)（2021）

## 1. 论文信息与边界声明
- **论文**：OSCCA / TC260 Cryptography Standards Committee, *"GB/T 17964-2021: Modes of Operation for Block Ciphers (SM4-CFB and SM4-OFB Specification)"*（GB/T 17964-2021 (Chinese National Standard)，2021；库内 slug `oscca2021gbt17964-sm4cfb`）。
- **原始链接**：https://openstd.samr.gov.cn/bzgk/gb/newGbInfo?hcno=77B7247E3F073F424803587A08643083
- **关联算法**：`sm4-cfb`, `sm4-xts`, `sm4`｜分类：`block-mode-shangmi`。
- **严格边界**：GB/T 17964-2021 SM4-CFB128 arbitrary-length encrypt/decrypt check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_oscca2021gbt17964_sm4cfb`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper oscca2021gbt17964-sm4cfb`）。
- **实测核心指标**：
  - `paper_slug`: `oscca2021gbt17964-sm4cfb`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `GB/T 17964-2021 SM4-CFB128 arbitrary-length encrypt/decrypt verified`
  - `metrics`: `{'ct_prefix': '41dab3351d975f94'}`

## 4. 复现注意事项与易错陷阱
- SM4-CFB128 (GB/T 17964-2021) 为无认证自同步反馈模式，需使用不可预测随机 128-bit IV 并在需要防篡改时切换至 SM4-GCM 或 SM4-CCM。
- SM4-XTS (GB/T 17964 / IEEE P1619) 要求双独立密钥 K1||K2（32 字节）且仅提供机密性不提供完整性认证，非整块尾数据须按 CTS 密文窃取规则交换末两块掩码顺序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper oscca2021gbt17964-sm4cfb
symagent repro-paper oscca2021gbt17964-sm4cfb --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
