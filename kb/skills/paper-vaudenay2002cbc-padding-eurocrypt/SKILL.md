---
name: paper-vaudenay2002cbc-padding-eurocrypt
description: "Paper reproduction playbook for Serge Vaudenay (2002, vaudenay2002cbc-padding-eurocrypt) - Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS..."
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, SM4-CBC, mode-attack, vaudenay2002cbc-padding-eurocrypt]
---

# 论文复现指南：Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS...（2002）

## 1. 论文信息与边界声明
- **论文**：Serge Vaudenay, *"Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS..."*（EUROCRYPT 2002 (LNCS 2332)，2002；库内 slug `vaudenay2002cbc-padding-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/3-540-46035-7_35
- **关联算法**：`aes-cbc`, `sm4-cbc`｜分类：`mode-attack`。
- **严格边界**：Live Vaudenay AES-CBC padding oracle full-block recovery

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_vaudenay2002cbc_padding_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper vaudenay2002cbc-padding-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `vaudenay2002cbc-padding-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live Vaudenay AES-CBC padding oracle recovered 16/16 bytes in 1043 queries`
  - `metrics`: `{'queries': 1043, 'recovered_utf8': 'SECRET_KEY=42!'}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- SM4-CBC (GB/T 17964-2021) 同理面临未认证填充预言机与可预测 IV 选择明文区分风险，国密 TLS 1.3 (RFC 8998) 已全面转向 SM4-GCM / SM4-CCM。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper vaudenay2002cbc-padding-eurocrypt
symagent repro-paper vaudenay2002cbc-padding-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
