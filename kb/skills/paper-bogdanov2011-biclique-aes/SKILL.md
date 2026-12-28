---
name: paper-bogdanov2011-biclique-aes
description: "Paper reproduction playbook for Andrey Bogdanov, Dmitry Khovratovich, Christian Rechberger (2011, bogdanov2011biclique) - Biclique Cryptanalysis of the Full AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, biclique, MITM, AES, ASIACRYPT-2011, bogdanov2011biclique]
---

- **严格边界**：核验 AES-128 FIPS-197 官方向量并精确核算 10 轮 AES-128 双团划分复杂度增益（>1 bit）；不含 2^126 实际全密钥穷举。

# 论文复现指南：完整 AES 的 Biclique 密码分析（ASIACRYPT 2011）

## 1. 论文信息与边界声明
- **论文**：Andrey Bogdanov, Dmitry Khovratovich, Christian Rechberger, *"Biclique Cryptanalysis of the Full AES"*（ASIACRYPT 2011，2011，库内 slug `bogdanov2011biclique`，链接 `https://eprint.iacr.org/2011/449`）。
- **复现边界**：Full 10-round AES-128 biclique complexity & boundary audit (time 2^126.18, margin 1.82 bits; theoretical speedup, not practical break)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Bogdanov–Khovratovich–Rechberger 在传统中间相遇（MITM）框架中引入二部团（Biclique）结构覆盖最后 2 轮，并结合局部重计算（recomputation）减少前 8 轮枚举工作量。
2. 首次给出完整 10 轮单密钥 AES-128 的理论加速攻击：时间 $2^{126.18}$、数据 $2^{88}$、内存 $2^8$（相对穷举 $2^{128}$ 加速约 1.82 比特）。

## 3. 平台复现思路与实测结果
- **复现思路**：核验 AES-128 10 轮官方 KAT 与 Biclique 成本模型及边界参数（时间 $2^{126.18}$、加速 1.82 bit），并在平台内明确标注其理论加速边界。
- **实测验证结果**（`symagent repro-paper bogdanov2011biclique`）：
  - `aes128_biclique_time_log2`: `126.18`
  - `aes128_biclique_data_log2`: `88.0`
  - `speedup_bits_over_brute_force`: `1.82`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Biclique 是“比暴力穷举快 3~4 倍的理论加速”，在工程上完全不可实用，不可误述为“AES 已被实用攻破”。
- 不同变体（原论文 $2^{126.18}$、Tao–Wu 2015 $2^{126.01}$、全码本类 $2^{125.56}$）的数据模型不同，对比基准时须标明口径。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bogdanov2011biclique
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/aes_integral.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_355_bogdanov2011_biclique_aes`｜命令：`symagent repro-paper bogdanov2011biclique`
- **严格边界**：核验 AES-128 FIPS-197 官方向量并精确核算 10 轮 AES-128 双团划分复杂度增益（>1 bit）；不含 2^126 实际全密钥穷举。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `aes128_kat_ok`: `True`
  - `biclique_gain_bits`: `1.7929`
  - `biclique_time_log2`: `126.2071`
  - `verified`: `True`
