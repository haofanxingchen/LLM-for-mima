---
name: paper-dworkin2001sp80038a-cbc-ctr
description: "Paper reproduction playbook for Morris Dworkin (2001, dworkin2001sp80038a-cbc-ctr) - NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation — CBC and CTR Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, AES-CTR, block-mode, dworkin2001sp80038a-cbc-ctr]
---

# 论文复现指南：NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation — CBC and CTR Modes（2001）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation — CBC and CTR Modes"*（NIST Special Publication 800-38A §6.2 & §6.5，2001；库内 slug `dworkin2001sp80038a-cbc-ctr`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38A#F2
- **关联算法**：`aes-cbc`, `aes-ctr`｜分类：`block-mode`。
- **严格边界**：NIST SP 800-38A F.2.1 CBC & F.5.1 CTR vectors

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_dworkin2001sp80038a_cbc_ctr`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dworkin2001sp80038a-cbc-ctr`）。
- **实测核心指标**：
  - `paper_slug`: `dworkin2001sp80038a-cbc-ctr`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-38A F.2.1 AES-CBC & F.5.1 AES-CTR official vectors verified bit-exact`
  - `metrics`: `{'cbc': '7649abac8119b246', 'ctr': '874d6191b620e326'}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2001sp80038a-cbc-ctr
symagent repro-paper dworkin2001sp80038a-cbc-ctr --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
