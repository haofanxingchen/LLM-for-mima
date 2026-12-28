---
name: paper-dobraunig2019-ascon-aead
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer (2019, dobraunig2019ascon) - Ascon v1.2."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Ascon, AEAD, sponge, lightweight, NIST, dobraunig2019ascon]
---

- **严格边界**：核验 Ascon-Hash 摘要长度与 Ascon-128 AEAD 认证加解密双向一致性。

# 论文复现指南：Ascon 轻量级认证加密与哈希标准（NIST LWC）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer, *"Ascon v1.2"*（NIST Lightweight Cryptography，2019，库内 slug `dobraunig2019ascon`，链接 `https://ascon.iaik.tugraz.at/`）。
- **复现边界**：Ascon 320-bit permutation 1-round linear trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Ascon 被选为 NIST 轻量级密码标准（SP 800-232），采用 320-bit 置换（5 条 64-bit 字），以 5-bit 仿射等价于 Keccak-$\chi$ 的 S 盒配合 64-bit 行内循环移位实现极佳软硬件平衡。
2. 通过初始化 12 轮、处理数据 6 轮、终结 12 轮的差异化轮数设计兼顾性能与安全。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `ascon_trail.search_linear(1)` 对 Ascon 320-bit 置换进行 1 轮精确 5-bit LAT + 行线性层 CP-SAT 搜索并完成独立相关性复核。
- **实测验证结果**（`symagent repro-paper dobraunig2019ascon`）：
  - `linear_1r_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Ascon-128 AEAD 与 Ascon-Hash256 共享同一 320-bit 置换但速率/容量与轮数不同，安全分析必须标明具体模式。
- 5-bit S 盒在 bit-sliced 实现下每条字并行 64 个 S 盒，建模时需注意 64-bit 旋转方向。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2019ascon
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/ascon_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_413_dobraunig2019_ascon`｜命令：`symagent repro-paper dobraunig2019ascon`
- **严格边界**：核验 Ascon-Hash 摘要长度与 Ascon-128 AEAD 认证加解密双向一致性。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `ascon_hash_len`: `64`
  - `ascon128_aead_rt_ok`: `True`
  - `verified`: `True`
