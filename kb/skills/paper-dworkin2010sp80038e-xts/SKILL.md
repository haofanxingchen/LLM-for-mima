---
name: paper-dworkin2010sp80038e-xts
description: "Paper reproduction playbook for Morris Dworkin (2010, dworkin2010sp80038e-xts) - NIST SP 800-38E: Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for Confidentiality on Storage Devices"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, AES-256-XTS, storage-encryption, dworkin2010sp80038e-xts]
---

# 论文复现指南：NIST SP 800-38E: Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for Confidentiality on Storage Devices（2010）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"NIST SP 800-38E: Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for Confidentiality on Storage Devices"*（NIST SP 800-38E，2010；库内 slug `dworkin2010sp80038e-xts`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38E
- **关联算法**：`aes-xts`, `aes-256-xts`｜分类：`storage-encryption`。
- **严格边界**：联动 Engine #48 验证 XTS-AES-256 扇区/块 Tweak 隔离及无完整性静默块剪贴篡改。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Approves IEEE Std 1619-2007 XTS-AES-128 and XTS-AES-256 (512-bit dual key) for block-oriented storage confidentiality, imposing a 2^20 AES-block data unit ceiling and noting lack of authentication.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_dworkin2010sp80038e`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dworkin2010sp80038e-xts`）。
- **实测核心指标**：
  - `verified`: `True`
  - `tweak_isolation_ok`: `True`
  - `xts_lacks_integrity_splice_proven`: `True`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- IEEE P1619 / SP 800-38E XTS-AES-256 仅提供扇区机密性而无认证标签，同扇区历史快照块剪贴可静默篡改明文，高威胁存储须采用认证盘模式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2010sp80038e-xts
symagent repro-paper dworkin2010sp80038e-xts --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
