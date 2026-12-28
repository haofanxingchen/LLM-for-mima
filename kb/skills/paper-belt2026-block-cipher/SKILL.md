---
name: paper-belt2026-block-cipher
description: "Paper reproduction playbook for Sergey Agievich, Victor Galinskij, Nikolai Mikulich, Yuriy Kharin (2026, arxiv-2610-31178) - Bel-T (BelT) Block Cipher."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Bel-T, block-cipher, ARX-Sbox, differential, arxiv-2610-31178]
---

- **严格边界**：完整核验白俄罗斯标准 Bel-T-256（STB 34.101.31）官方测试向量双向一致性及 8-bit H-S 盒 DU、NL、代数次数；属标准规范核验。

# 论文复现指南：Bel-T（BelT）分组密码结构与首轮差分分析（2026）

## 1. 论文信息与边界声明
- **论文**：Sergey Agievich, Victor Galinskij, Nikolai Mikulich, Yuriy Kharin, *"Bel-T (BelT) Block Cipher"*（arXiv，2026，库内 slug `arxiv-2610-31178`，链接 `https://arxiv.org/abs/2610.31178`）。
- **复现边界**：1-round Bel-T H S-box + 32-bit add/sub fixed-key differential trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Bel-T 是白俄罗斯国家分组密码标准（STB 34.101.31），128-bit 分组、256-bit 密钥、8 轮，融合了 8-bit 查表 S 盒 $H$、32-bit 模加/模减与循环移位。
2. 其混合 S 盒 + 模加/模减结构要求建模器同时支持 8-bit DDT 与 32-bit 进位自动机。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `belt_trail.search(rounds=1, input_diff=1)` 在固定密钥模型下对 Bel-T 首轮建立 $H$ S 盒 + 32-bit 模加/模减差分模型并独立复核。
- **实测验证结果**（`symagent repro-paper arxiv-2610-31178`）：
  - `belt_1r_diff_log2`: `-64.486577`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Bel-T 既包含模加又包含模减，两者进位差分约束不同，且首轮固定密钥模型属于降轮验证。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2610-31178
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/belt_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_270_belt2026_spec`｜命令：`symagent repro-paper arxiv-2610-31178`
- **严格边界**：完整核验白俄罗斯标准 Bel-T-256（STB 34.101.31）官方测试向量双向一致性及 8-bit H-S 盒 DU、NL、代数次数；属标准规范核验。
- **实测耗时**：`0.053s`
- **实测指标**：
  - `belt256_stb_kat_ok`: `True`
  - `belt_h_sbox_du`: `8`
  - `belt_h_sbox_nl`: `102`
  - `belt_h_sbox_deg`: `7`
  - `verified`: `True`
