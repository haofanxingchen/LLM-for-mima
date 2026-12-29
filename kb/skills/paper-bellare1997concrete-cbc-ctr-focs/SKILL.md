---
name: paper-bellare1997concrete-cbc-ctr-focs
description: "Paper reproduction playbook for Mihir Bellare, Anand Desai, Eron Jokipii, Phillip Rogaway (1997, bellare1997concrete-cbc-ctr-focs) - A Concrete Security Treatment of Symmetric Encryption: IND-CPA Bounds for CBC and CTR Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, AES-CTR, mode-attack, bellare1997concrete-cbc-ctr-focs]
---

# 论文复现指南：A Concrete Security Treatment of Symmetric Encryption: IND-CPA Bounds for CBC and CTR Modes（1997）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Anand Desai, Eron Jokipii, Phillip Rogaway, *"A Concrete Security Treatment of Symmetric Encryption: IND-CPA Bounds for CBC and CTR Modes"*（IEEE FOCS 1997，1997；库内 slug `bellare1997concrete-cbc-ctr-focs`）。
- **原始链接**：https://doi.org/10.1109/SFCS.1997.646128
- **关联算法**：`aes-cbc`, `aes-ctr`｜分类：`mode-attack`。
- **严格边界**：Live AES-CTR two-time-pad XOR leak & 1-op malleability

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bellare1997concrete_cbc_ctr_focs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare1997concrete-cbc-ctr-focs`）。
- **实测核心指标**：
  - `paper_slug`: `bellare1997concrete-cbc-ctr-focs`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live AES-CTR two-time-pad plaintext XOR leak & 1-op malleability verified`
  - `metrics`: `{'two_time_pad_exact': True, 'malleability_exact': True}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare1997concrete-cbc-ctr-focs
symagent repro-paper bellare1997concrete-cbc-ctr-focs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
