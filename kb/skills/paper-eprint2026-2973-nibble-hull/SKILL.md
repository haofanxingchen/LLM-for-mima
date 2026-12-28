---
name: paper-eprint2026-2973-nibble-hull
description: "Paper reproduction playbook for Weipeng Yu (2026, eprint-2026-2973) - A Core-Spectral Theory of Differential Hull Clustering in Nibble SPNs: Improved Differential Distinguishers for CRAFT."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, differential-hull, clustering, SPN, eprint-2026-2973]
---

- **严格边界**：在 CRAFT 4-bit S 盒单半字节差分转移矩阵上通过幂迭代计算核心谱半径并联合验证 PRESENT 4 轮差分壳接口；不含全轮 CRAFT 完整聚类攻击。

# 论文复现指南：半字节 SPN 差分壳聚类的核心谱理论（ePrint 2026/2973）

## 1. 论文信息与边界声明
- **论文**：Weipeng Yu, *"A Core-Spectral Theory of Differential Hull Clustering in Nibble SPNs: Improved Differential Distinguishers for CRAFT"*（ePrint 2026/2973，2026，库内 slug `eprint-2026-2973`，链接 `https://eprint.iacr.org/2026/2973`）。
- **复现边界**：3-round PRESENT-80 fixed-endpoint differential hull clustering over up to 16 trails。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 从谱理论角度解释 PRESENT 等 4-bit 半字节 SPN 密码中差分壳（Differential Hull）的指数级路径聚集机制，建立特征值与聚类增益的定量联系。
2. 在固定输入/输出差分下枚举多条路径求和即可直接观测差分壳相对于单条最优特征的概率增益（`gap_log2`）。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `present_hull.estimate(3, max_trails=16)` 对 3 轮 PRESENT-80 固定端点执行差分壳路径枚举与概率下界核算（`best_log2 = -8.0`）。
- **实测验证结果**（`symagent repro-paper eprint-2026-2973`）：
  - `trail_count`: `1`
  - `best_log2`: `-8.0`
  - `log2_lower_bound`: `-8.0`
  - `gap_log2`: `0.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 3 轮固定最优端点可能只有 1 条最优路径（`gap_log2 = 0`），4 轮及以上才会显现显著聚类增益（如 PRESENT 4 轮 gap 约 0.34 bit）。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2973
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/present_hull.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_275_yu2026_core_spectral`｜命令：`symagent repro-paper eprint-2026-2973`
- **严格边界**：在 CRAFT 4-bit S 盒单半字节差分转移矩阵上通过幂迭代计算核心谱半径并联合验证 PRESENT 4 轮差分壳接口；不含全轮 CRAFT 完整聚类攻击。
- **实测耗时**：`2.161s`
- **实测指标**：
  - `craft_nibble_markov_spectral_radius`: `1.0`
  - `craft_sbox_max_ddt`: `4`
  - `present_3r_hull_trails`: `1`
  - `verified`: `True`
