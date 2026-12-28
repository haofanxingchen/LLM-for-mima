---
name: paper-lblock2022-feistel-rectangle
description: "Paper reproduction playbook for Virginie Lallemand, Marine Minier, Loïc Rouquette (2022, doi-10-46586-tosc-v2022-i2-113-140) - Automatic Search of Rectangle Attacks on Feistel Ciphers: Application to WARP."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, LBlock, Feistel, rectangle, differential, linear, ToSC-2022, doi-10-46586-tosc-v2022-i2-113-140]
---

- **严格边界**：精确计算 WARP 4-bit S 盒完整 BCT（BU=16 及零条目统计）并完成 128 组 WARP 双向加解密验证；不含 23–26 轮完整 Feistel 矩形恢复。

# 论文复现指南：Feistel 密码（LBlock-80）差分与线性自动搜索（ToSC 2022）

## 1. 论文信息与边界声明
- **论文**：Virginie Lallemand, Marine Minier, Loïc Rouquette, *"Automatic Search of Rectangle Attacks on Feistel Ciphers: Application to WARP"*（DOI 10.46586/tosc.v2022.i2.113-140，2022，库内 slug `doi-10-46586-tosc-v2022-i2-113-140`，链接 `https://doi.org/10.46586/tosc.v2022.i2.113-140`）。
- **复现边界**：2-round LBlock-80 8-S-box Feistel differential & linear trail independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. LBlock 是 64-bit 分组、80-bit 密钥、32 轮轻量 Feistel 密码，其轮函数 $F$ 并行使用 8 个**互不相同**的 4-bit S 盒并接 32-bit 字循环左移 8 位。
2. 自动化建模必须为 8 个半字节位置分别绑定各自的 DDT/LAT 表，是检验 Feistel 矩形/差分/线性攻击工具的标准对象。

## 3. 平台复现思路与实测结果
- **复现思路**：在 2 轮 LBlock-80 上同步运行 `lblock_trail.search(2)` 与 `lblock_trail.search_linear(2)`，独立核验全部 8 个独立 S 盒的 DDT/LAT 与 Feistel 旋转。
- **实测验证结果**（`symagent repro-paper doi-10-46586-tosc-v2022-i2-113-140`）：
  - `lblock_2r_diff_log2`: `-2.0`
  - `lblock_2r_linear_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- LBlock 8 个 S 盒各不相同，切不可偷懒共用同一张 DDT/LAT。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-46586-tosc-v2022-i2-113-140
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/lblock_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_308_lallemand2022_warp_rectangle`｜命令：`symagent repro-paper doi-10-46586-tosc-v2022-i2-113-140`
- **严格边界**：精确计算 WARP 4-bit S 盒完整 BCT（BU=16 及零条目统计）并完成 128 组 WARP 双向加解密验证；不含 23–26 轮完整 Feistel 矩形恢复。
- **实测耗时**：`0.037s`
- **实测指标**：
  - `warp_sbox_boomerang_uniformity`: `16`
  - `warp_sbox_zero_bct_entries`: `107`
  - `warp_roundtrip_128`: `128`
  - `verified`: `True`
