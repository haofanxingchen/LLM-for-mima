---
name: paper-turan2010sp800-132-pbkdf
description: "Paper reproduction playbook for Meltem Sönmez Turan, Elaine Barker, William Burr, Lily Chen (2010, turan2010sp800-132-pbkdf) - NIST SP 800-132: Recommendation for Password-Based Key Derivation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PBKDF2-SHA256, 1.3-K, turan2010sp800-132-pbkdf]
---

# 论文复现指南：NIST SP 800-132: Recommendation for Password-Based Key Derivation（2010）

## 1. 论文信息与边界声明
- **论文**：Meltem Sönmez Turan, Elaine Barker, William Burr, Lily Chen, *"NIST SP 800-132: Recommendation for Password-Based Key Derivation"*（NIST Special Publication 800-132，2010；库内 slug `turan2010sp800-132-pbkdf`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-132
- **关联算法**：`pbkdf2-sha256`｜分类：`1.3-K`。
- **严格边界**：Verifies 128-bit salt 1-bit avalanche diffusion and hashlib equivalence for PBKDF2-HMAC-SHA-256.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes NIST guidance for PBKDF2 salt length (>=128 bits), iteration counts, and security boundaries against GPU/ASIC offline cracking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_turan2010sp800_132_pbkdf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper turan2010sp800-132-pbkdf`）。
- **实测核心指标**：
  - `salt_1bit_avalanche_256b`: `135`
  - `matches_hashlib`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PBKDF2-HMAC-SHA-256 (RFC 8018 / SP 800-132) 非内存硬（易受 GPU/ASIC 并行爆破），部署时应搭配 >=128-bit 随机盐值与高迭代次数 c，且派生长度超过 32B 会倍增攻击者与防御者不对称成本。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper turan2010sp800-132-pbkdf
symagent repro-paper turan2010sp800-132-pbkdf --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
