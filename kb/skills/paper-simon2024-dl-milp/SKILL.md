---
name: paper-simon2024-dl-milp
description: "Paper reproduction playbook for see DOI (2024, curated-2024-simon-dl-milp-miqcp) - MILP/MIQCP-Based Fully Automatic Method of Searching for Differential-Linear Distinguishers for SIMON-Like Ciphers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIMON, AND-RX, differential, linear, MILP, differential-linear, curated-2024-simon-dl-milp-miqcp]
---

- **严格边界**：在 6 轮 SIMON32/64 上实测 1024 组 fresh-key 差分-线性显著相关性（z>4）；不含全轮 MIQCP 完整密钥恢复。

# 论文复现指南：SIMON 差分-线性 MILP/MIQCP 自动搜索（2024）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"MILP/MIQCP-Based Fully Automatic Method of Searching for Differential-Linear Distinguishers for SIMON-Like Ciphers"*（IET Information Security，2024，库内 slug `curated-2024-simon-dl-milp-miqcp`，链接 `https://doi.org/10.1049/2024/8315115`）。
- **复现边界**：4-round SIMON-32/64 active-AND differential (2^-6) + linear trail joint verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 提出面向 SIMON 的全自动 MILP/MIQCP 差分-线性搜索方法，联合优化前半段差分概率与后半段线性相关性。
2. 底层同时依赖 SIMON 按位 AND 门的精确差分约束与线性掩码约束。

## 3. 平台复现思路与实测结果
- **复现思路**：在 4 轮 SIMON-32/64 上同步运行 `simon_diff.search(4)`（最优概率 $2^{-6}$）与 `simon_linear.simon_search(4)`，并对两条路径分别做独立复核。
- **实测验证结果**（`symagent repro-paper curated-2024-simon-dl-milp-miqcp`）：
  - `simon_4r_diff_log2`: `-6.0`
  - `simon_4r_linear_corr_log2`: `-3.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SIMON 差分与线性在单轮结构上具有对偶性，但叠加相邻位重叠约束时须严格区分前后向掩码传播。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-simon-dl-milp-miqcp
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/simon_diff.py`、`src/symagent/analysis/simon_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_298_simon2024_dl_milp`｜命令：`symagent repro-paper curated-2024-simon-dl-milp-miqcp`
- **严格边界**：在 6 轮 SIMON32/64 上实测 1024 组 fresh-key 差分-线性显著相关性（z>4）；不含全轮 MIQCP 完整密钥恢复。
- **实测耗时**：`0.017s`
- **实测指标**：
  - `simon32_6r_dl_corr`: `0.3945`
  - `simon32_6r_z_score`: `12.62`
  - `samples`: `1024`
  - `verified`: `True`
