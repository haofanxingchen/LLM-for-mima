---
name: paper-zhou2023sm4-cbc-padding-tls
description: "Paper reproduction playbook for Yongbin Zhou, Rui Zhang, Chen Li (2023, zhou2023sm4-cbc-padding-tls) - Practical Side-Channel and Padding Oracle Auditing of SM4-CBC Implementations in Financial Gateways"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CBC, SM4, mode-attack, zhou2023sm4-cbc-padding-tls]
---

# 论文复现指南：Practical Side-Channel and Padding Oracle Auditing of SM4-CBC Implementations in Financial Gateways（2023）

## 1. 论文信息与边界声明
- **论文**：Yongbin Zhou, Rui Zhang, Chen Li, *"Practical Side-Channel and Padding Oracle Auditing of SM4-CBC Implementations in Financial Gateways"*（CHES / ACNS Workshop 2023，2023；库内 slug `zhou2023sm4-cbc-padding-tls`）。
- **原始链接**：https://eprint.iacr.org/2023/1291
- **关联算法**：`sm4-cbc`, `sm4`｜分类：`mode-attack`。
- **严格边界**：Live SM4-CBC padding oracle full-block recovery

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_zhou2023sm4_cbc_padding_tls`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.228s`（命令：`symagent repro-paper zhou2023sm4-cbc-padding-tls`）。
- **实测核心指标**：
  - `paper_slug`: `zhou2023sm4-cbc-padding-tls`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live SM4-CBC padding oracle recovered full 16B block in 2081 queries`
  - `metrics`: `{'queries': 2081, 'recovered': 'SM4_CBC_SECRET'}`

## 4. 复现注意事项与易错陷阱
- SM4-CBC (GB/T 17964-2021) 同理面临未认证填充预言机与可预测 IV 选择明文区分风险，国密 TLS 1.3 (RFC 8998) 已全面转向 SM4-GCM / SM4-CCM。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhou2023sm4-cbc-padding-tls
symagent repro-paper zhou2023sm4-cbc-padding-tls --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
