---
name: paper-tosc2020-romulus
description: "Paper reproduction playbook for Chun Guo, Tetsu Iwata, Mustafa Khairallah, Kazuhiko Minematsu, Thomas Peyrin (2020, tosc2020-romulus) - Romulus v1.3: Tweakable Block Cipher-Based Lightweight Authenticated Encryption and Hash"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROMULUS, SKINNY, aead-nist-lwc, tosc2020-romulus]
---

# 论文复现指南：Romulus v1.3: Tweakable Block Cipher-Based Lightweight Authenticated Encryption and Hash（2020）

## 1. 论文信息与边界声明
- **论文**：Chun Guo, Tetsu Iwata, Mustafa Khairallah, Kazuhiko Minematsu, Thomas Peyrin, *"Romulus v1.3: Tweakable Block Cipher-Based Lightweight Authenticated Encryption and Hash"*（IACR ToSC 2020(S1) / NIST LWC Finalist，2020；库内 slug `tosc2020-romulus`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8619
- **关联算法**：`romulus`, `skinny`｜分类：`aead/nist-lwc`。
- **严格边界**：Romulus-N AEAD roundtrip, 56-bit LFSR block-counter distinctness, rho feedback bijection, and TK3 2-round linear tweakey cancellation over 40-round Skinny-128-384+.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NIST LWC finalist Romulus family (Romulus-N, Romulus-M, Romulus-T, Romulus-H) built on the 40-round Skinny-128-384+ tweakable block cipher with single-pass TBC mode security.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_tosc2020_romulus`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper tosc2020-romulus`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `lfsr56_distinct_100`: `100`
  - `rho_bijection_ok`: `True`
  - `tk3_zero_diff_rounds`: `[0, 1, 2, 3, 5]`
  - `tag_hex`: `2d9534c3d82e28d4df431af8e33fd332`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Romulus-N 底层为 40 轮 Skinny-128-384+（非 56 轮原版 Skinny-128-384），且使用 56 位 LFSR 块计数器与 rho 双射反馈；TK3 抵消性质仅在相关调柄密钥模型成立。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tosc2020-romulus
symagent repro-paper tosc2020-romulus --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
