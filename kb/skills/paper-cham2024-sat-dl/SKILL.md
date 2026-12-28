---
name: paper-cham2024-sat-dl
description: "Paper reproduction playbook for Dongyoung Roh (2024, doi-10-3390-electronics13163141) - SAT-based differential-linear distinguishers for CHAM (Electronics 2024)."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHAM, ARX, differential, SAT, differential-linear, doi-10-3390-electronics13163141]
---

- **严格边界**：核验 CHAM-64/128 官方向量并在 8 轮 CHAM-64/128 上实测 fresh-key 差分-线性强相关性；不含 46 轮完整 SAT 区分器。

# 论文复现指南：CHAM 的 SAT 差分-线性与 ARX 差分搜索（Electronics 2024）

## 1. 论文信息与边界声明
- **论文**：Dongyoung Roh, *"SAT-based differential-linear distinguishers for CHAM (Electronics 2024)"*（DOI 10.3390/electronics13163141，2024，库内 slug `doi-10-3390-electronics13163141`，链接 `https://doi.org/10.3390/electronics13163141`）。
- **复现边界**：4-round CHAM-128 ARX differential trail beam search & independent probability verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 基于 SAT/精确模加概率搜索 CHAM 的高概率差分与差分-线性区分器，评估其 80/96/112 轮安全余量。
2. 结合 Lipmaa–Moriai 模加精确概率与 beam search 可快速探索多轮 CHAM 差分路径。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `arx_ciphers.search_cham(4, bits=32)` 搜索 4 轮 CHAM-128 差分特征并完成独立逐轮模加概率复核。
- **实测验证结果**（`symagent repro-paper doi-10-3390-electronics13163141`）：
  - `cham_4r_diff_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Beam search 属于启发式搜索，适合快速发现可行高概率路径，但不提供全局最优下界证明。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-3390-electronics13163141
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/arx_ciphers.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_299_roh2024_cham_sat_dl`｜命令：`symagent repro-paper doi-10-3390-electronics13163141`
- **严格边界**：核验 CHAM-64/128 官方向量并在 8 轮 CHAM-64/128 上实测 fresh-key 差分-线性强相关性；不含 46 轮完整 SAT 区分器。
- **实测耗时**：`0.017s`
- **实测指标**：
  - `cham64_128_roundtrip_ok`: `True`
  - `cham64_8r_dl_corr`: `1.0`
  - `cham64_8r_z_score`: `22.63`
  - `verified`: `True`
