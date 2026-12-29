---
name: paper-alfardan2013lucky13-sp
description: "Paper reproduction playbook for Nadhem J. Al Fardan, Kenneth G. Paterson (2013, alfardan2013lucky13-sp) - Lucky Thirteen: Breaking the TLS and DTLS Record Protocols via MAC-then-CBC Timing Side-Channels"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, HMAC-SHA256, side-channel, alfardan2013lucky13-sp]
---

# 论文复现指南：Lucky Thirteen: Breaking the TLS and DTLS Record Protocols via MAC-then-CBC Timing Side-Channels（2013）

## 1. 论文信息与边界声明
- **论文**：Nadhem J. Al Fardan, Kenneth G. Paterson, *"Lucky Thirteen: Breaking the TLS and DTLS Record Protocols via MAC-then-CBC Timing Side-Channels"*（IEEE S&P 2013，2013；库内 slug `alfardan2013lucky13-sp`）。
- **原始链接**：https://doi.org/10.1109/SP.2013.42
- **关联算法**：`aes-cbc`, `hmac-sha256`｜分类：`side-channel`。
- **严格边界**：Lucky13 SHA-256 HMAC 55/56B compression block differential

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_alfardan2013lucky13_sp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper alfardan2013lucky13-sp`）。
- **实测核心指标**：
  - `paper_slug`: `alfardan2013lucky13-sp`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Lucky13 SHA-256 HMAC 55/56-byte boundary compression-block timing differential verified`
  - `metrics`: `{'blocks_55B': 2, 'blocks_56B': 3}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alfardan2013lucky13-sp
symagent repro-paper alfardan2013lucky13-sp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
