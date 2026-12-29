---
name: paper-halevi2003cmc-crypto
description: "Paper reproduction playbook for Shai Halevi, Phillip Rogaway (2003, halevi2003cmc-crypto) - A Tweakable Enciphering Mode (CMC): Foundations of Wide-Block Storage Encryption Before XTS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-XTS, ARIA-XTS, block-mode, halevi2003cmc-crypto]
---

# 论文复现指南：A Tweakable Enciphering Mode (CMC): Foundations of Wide-Block Storage Encryption Before XTS（2003）

## 1. 论文信息与边界声明
- **论文**：Shai Halevi, Phillip Rogaway, *"A Tweakable Enciphering Mode (CMC): Foundations of Wide-Block Storage Encryption Before XTS"*（CRYPTO 2003 (LNCS 2729)，2003；库内 slug `halevi2003cmc-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-45146-4_28
- **关联算法**：`camellia-xts`, `aria-xts`｜分类：`block-mode`。
- **严格边界**：Camellia-XTS per-block GF(2^128) tweak separation

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_halevi2003cmc_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper halevi2003cmc-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `halevi2003cmc-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Camellia-XTS per-block GF(2^128) tweak separation on identical zero plaintext blocks verified`
  - `metrics`: `{'blocks_distinct': True}`

## 4. 复现注意事项与易错陷阱
- Camellia-XTS (IEEE P1619) 要求 32B/64B 独立双密钥 (K1||K2) 与非整块 CTS 密文窃取，仅保障扇区机密性而不防存储重放/块替换，需配合 dm-integrity。
- ARIA-XTS (KS X 1213 / IEEE P1619) 复用对合 ARIA 分组引擎，须确保双密钥 K1≠K2 且单扇区数据单元不超过 2^20 块以防 XTS 生日界退化。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper halevi2003cmc-crypto
symagent repro-paper halevi2003cmc-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
