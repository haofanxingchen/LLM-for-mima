---
name: paper-tosc2020-elephant
description: "Paper reproduction playbook for Tim Beyne, Yu Long Chen, Christoph Dobraunig, Bart Mennink (2020, tosc2020-elephant) - Dumbo, Jumbo, and Delirium: Parallel Authenticated Encryption for the Lightweight Circus"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ELEPHANT, SPONGENT, aead-nist-lwc, tosc2020-elephant]
---

# 论文复现指南：Dumbo, Jumbo, and Delirium: Parallel Authenticated Encryption for the Lightweight Circus（2020）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Yu Long Chen, Christoph Dobraunig, Bart Mennink, *"Dumbo, Jumbo, and Delirium: Parallel Authenticated Encryption for the Lightweight Circus"*（IACR ToSC 2020(S1), pp. 5-30 / NIST LWC Finalist，2020；库内 slug `tosc2020-elephant`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8613
- **关联算法**：`elephant`, `spongent`｜分类：`aead/nist-lwc`。
- **严格边界**：Elephant-160 v2 Dumbo Encrypt-then-MAC roundtrip, forgery rejection, and 64-step Dumbo LFSR mask uniqueness over Spongent-pi[160].

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NIST LWC finalist Elephant (Dumbo on Spongent-pi[160], Jumbo on Spongent-pi[176], Delirium on Keccak-f[200]), a parallel nonce-based Encrypt-then-MAC scheme using LFSR-masked permutation calls.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_tosc2020_elephant`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.097s`（命令：`symagent repro-paper tosc2020-elephant`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `tag_len_bytes`: `8`
  - `tampered_tag_rejected`: `True`
  - `distinct_lfsr_masks_64`: `64`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Elephant-160 v2 Dumbo 的掩码更新使用特定 20 字节 LFSR (phi_1)，明文加密与 AD/CT 认证采用 Encrypt-then-MAC 并行结构且需对末块填充 0x01。
- SPONGENT-88/160 左侧注入 lCounter、右侧注入按位反转后的 lCounter，且 pLayer 对最高位 b-1 固定映射至 b-1；不可把 PRESENT-64 的 64 位 pLayer 直接套用到 88/160 位状态。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tosc2020-elephant
symagent repro-paper tosc2020-elephant --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
