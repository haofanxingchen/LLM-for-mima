---
name: paper-contini2006hmac-sha1-dist
description: "Paper reproduction playbook for Scott Contini, Yiqun Lisa Yin (2006, contini2006hmac-sha1-dist) - Forgery and Partial Key-Recovery Attacks on HMAC and NMAC Using Hash Collisions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA1, 1.3-H, contini2006hmac-sha1-dist]
---

# 论文复现指南：Forgery and Partial Key-Recovery Attacks on HMAC and NMAC Using Hash Collisions（2006）

## 1. 论文信息与边界声明
- **论文**：Scott Contini, Yiqun Lisa Yin, *"Forgery and Partial Key-Recovery Attacks on HMAC and NMAC Using Hash Collisions"*（ASIACRYPT 2006 / LNCS 4284，2006；库内 slug `contini2006hmac-sha1-dist`）。
- **原始链接**：https://doi.org/10.1007/11935230_3
- **关联算法**：`hmac-sha1`｜分类：`1.3-H`。
- **严格边界**：Demonstrates HMAC long-key (>B) compression equivalence class K ~ SHA-1(K) yielding identical MAC tags.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs distinguishing and inner-key recovery attacks on HMAC/NMAC instantiated with MD4, MD5, SHA-0, and reduced SHA-1 via compression collisions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_contini2006hmac_sha1_dist`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper contini2006hmac-sha1-dist`）。
- **实测核心指标**：
  - `equivalent_key_collision`: `True`
  - `tag_hex`: `d04a73b444d1c47da83f7227fa690a6b5ab3acf3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA-1 (RFC 2202) 块长 B=64 字节；长度超过 64 字节的密钥先经 SHA-1 哈希至 20 字节，故任意超长密钥 K 与其摘要 SHA-1(K) 构成等价密钥类，但单密钥模型仍保 PRF 安全界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper contini2006hmac-sha1-dist
symagent repro-paper contini2006hmac-sha1-dist --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
