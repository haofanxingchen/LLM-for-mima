---
name: paper-biham2005neutral-bits
description: "Paper reproduction playbook for Eli Biham, Rafi Chen (2004, biham2005neutral-bits) - Near-Collisions of SHA-0 and Neutral Bits Technique"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA1, SHA256, 1.3-H, biham2005neutral-bits]
---

# 论文复现指南：Near-Collisions of SHA-0 and Neutral Bits Technique（2004）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Rafi Chen, *"Near-Collisions of SHA-0 and Neutral Bits Technique"*（CRYPTO 2004，2004；库内 slug `biham2005neutral-bits`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-28628-8_18
- **关联算法**：`sha1`, `sha256`｜分类：`1.3-H`。
- **严格边界**：Live SHA-256 Biham-Chen neutral-bit detector identifying 192 strictly neutral bits after locking prefix steps 0..9.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the neutral-bits technique for hash collision search, allowing exponentially many conforming pairs to be generated while preserving prefix step conditions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_biham2005neutral_bits`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.071s`（命令：`symagent repro-paper biham2005neutral-bits`）。
- **实测核心指标**：
  - `cipher`: `sha256`
  - `method`: `message-modification-and-neutral-bits`
  - `prefix_steps_locked`: `10`
  - `trials_per_word`: `64`
  - `strictly_neutral_message_words`: `[10, 11, 12, 13, 14, 15]`
  - `expected_neutral_words`: `[10, 11, 12, 13, 14, 15]`
  - `neutral_bits_available`: `192`
  - `disturbing_words`: `[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]`
  - `step0_target_a_exact_hit`: `True`
  - `verified`: `True`
  - `scope_boundary`: `Exact SHA-256 neutral-bit identification for locked prefix steps 0..9 (192 free neutral bits in W[10..15]); full 64-step SHA-256 collision remains secure.`
  - `elapsed_seconds`: `0.0708`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham2005neutral-bits
symagent repro-paper biham2005neutral-bits --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
