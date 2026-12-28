---
name: paper-warp2023-sat-linear
description: "Paper reproduction playbook for see DOI (2023, curated-2023-warp-sat-linear) - SAT-Based Security Evaluation for WARP against Linear Cryptanalysis."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, WARP, GFN, linear, SAT, CP-SAT, curated-2023-warp-sat-linear]
---

- **严格边界**：精确计算 WARP 4-bit S 盒完整 LAT 极值（|LAT|=4）并验证全部 15 个非零输出掩码的 Parseval 恒等式；非全轮 SAT 线性特征穷尽搜索。

# 论文复现指南：WARP 128-bit 轻量级 GFN 线性安全评估（2023）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"SAT-Based Security Evaluation for WARP against Linear Cryptanalysis"*（IET Information Security，2023，库内 slug `curated-2023-warp-sat-linear`，链接 `https://doi.org/10.1049/2023/5323380`）。
- **复现边界**：2-round WARP-128 32-nibble GFN linear trail search & independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. WARP 是 128-bit 分组、41 轮、32 分支 4-bit 广义 Feistel 网络（GFN），通过 SAT/CP-SAT 自动化线性搜索可精确求得其最小活跃 S 盒数与最优线性特征相关性。
2. GFN 每轮仅对一半分支（16 个半字节）施加 S 盒，线性掩码通过 Feistel XOR 分支与半字节置换跨轮传播。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `warp_trail.search_linear(2)` 在 2 轮 WARP-128 上搜索最优线性特征并完成独立 LAT 与置换复核。
- **实测验证结果**（`symagent repro-paper curated-2023-warp-sat-linear`）：
  - `warp_2r_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- WARP 与 CRAFT/MIDORI 共用同一 4-bit S 盒，但 32 分支 GFN 的轮扩散速度远慢于 SPN，需观察多轮特征趋势。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2023-warp-sat-linear
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/warp_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_285_warp2023_sat_linear`｜命令：`symagent repro-paper curated-2023-warp-sat-linear`
- **严格边界**：精确计算 WARP 4-bit S 盒完整 LAT 极值（|LAT|=4）并验证全部 15 个非零输出掩码的 Parseval 恒等式；非全轮 SAT 线性特征穷尽搜索。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `warp_sbox_max_abs_walsh`: `8`
  - `warp_lat_parseval_exact`: `True`
  - `verified`: `True`
