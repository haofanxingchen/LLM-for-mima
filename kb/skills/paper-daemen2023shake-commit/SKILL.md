---
name: paper-daemen2023shake-commit
description: "Paper reproduction playbook for Joan Daemen, Silvia Mella, Gilles Van Assche (2023, daemen2023shake-commit) - Committing Authenticated Encryption Based on SHAKE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE128, SHAKE256, KMAC-XOF128, KMAC-XOF256, committing-aead, daemen2023shake-commit]
---

# 论文复现指南：Committing Authenticated Encryption Based on SHAKE（2023）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Silvia Mella, Gilles Van Assche, *"Committing Authenticated Encryption Based on SHAKE"*（IACR ePrint 2023/1494，2023；库内 slug `daemen2023shake-commit`）。
- **原始链接**：https://eprint.iacr.org/2023/1494
- **关联算法**：`shake128`, `shake256`, `kmac-xof128`, `kmac-xof256`｜分类：`committing-aead`。
- **严格边界**：基于 FIPS 202 SHAKE256 实测上下文承诺 AEAD 标签在密钥与 Nonce 变化下的完全隔离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs full key- and context-committing authenticated encryption modes directly from standardized FIPS 202 SHAKE128/256 extendable-output sponge functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_daemen2023shake_commit`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper daemen2023shake-commit`）。
- **实测核心指标**：
  - `verified`: `True`
  - `shake256_committing_tags_distinct`: `True`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- NIST SP 800-185 §4.3.1 KMACXOF128 尾附 right_encode(0) 实现任意长度输出，切勿与固定长 KMAC128 混用；短截断输出抗碰撞强度降为 min(d/2, 128)。
- NIST SP 800-185 §4.3.2 KMACXOF256 具备 c=512 海绵容量与后量子安全余量，天然免疫长度扩展与 HMAC 超长密钥等价类。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen2023shake-commit
symagent repro-paper daemen2023shake-commit --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
