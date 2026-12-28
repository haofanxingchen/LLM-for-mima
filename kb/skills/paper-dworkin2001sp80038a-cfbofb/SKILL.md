---
name: paper-dworkin2001sp80038a-cfbofb
description: "Paper reproduction playbook for Morris Dworkin (2001, dworkin2001sp80038a-cfbofb) - NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation (CFB and OFB Modes)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CFB, AES-OFB, AES, block-mode, dworkin2001sp80038a-cfbofb]
---

# 论文复现指南：NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation (CFB and OFB Modes)（2001）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation (CFB and OFB Modes)"*（NIST Special Publication 800-38A，2001；库内 slug `dworkin2001sp80038a-cfbofb`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38A
- **关联算法**：`aes-cfb`, `aes-ofb`, `aes`｜分类：`block-mode`。
- **严格边界**：Bit-exact NIST SP 800-38A F.3.13 AES-CFB128 & F.4.1 AES-OFB.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_dworkin2001sp80038a_cfbofb`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper dworkin2001sp80038a-cfbofb`）。
- **实测核心指标**：
  - `paper_slug`: `dworkin2001sp80038a-cfbofb`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-38A Appendix F.3.13 AES-CFB128 & F.4.1 AES-OFB verified bit-exact`
  - `metrics`: `{'cfb_prefix': '3b3fd92eb72dad20', 'ofb_prefix': '3b3fd92eb72dad20'}`

## 4. 复现注意事项与易错陷阱
- AES-CFB128 (SP 800-38A) 仅提供机密性且无完整性校验，密文比特翻转将可控篡改对应明文位并破坏下一块，必须搭配 MAC 或迁移至 AEAD。
- AES-OFB (SP 800-38A) 为纯同步密钥流模式，IV 重用即触发二时光垫明文异或泄露且对密文篡改毫无察觉。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2001sp80038a-cfbofb
symagent repro-paper dworkin2001sp80038a-cfbofb --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
