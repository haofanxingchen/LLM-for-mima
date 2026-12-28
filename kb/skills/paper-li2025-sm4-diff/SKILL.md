---
name: paper-li2025-sm4-diff
description: "Paper reproduction playbook for Bingqing Li, Ling Sun (2025, li2025sm4diff) - Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM4, block-cipher, differential, clustering, li2025sm4diff]
---

- **严格边界**：核验 SM4 官方向量与线性变换 L 层单字节精确最小分支数 BN=5 及 5 轮差分搜索接口；不含 19–23 轮完整差分密钥恢复。

# 论文复现指南：SM4 面向密钥恢复的差分区分器与聚类分析（2025）

## 1. 论文信息与边界声明
- **论文**：Bingqing Li, Ling Sun, *"Exploring Key-Recovery-Friendly Differential Distinguishers for SM4 and Their Performance in Differential Attacks"*（ACISP 2025 / ePrint 2025/714，2025，库内 slug `li2025sm4diff`，链接 `https://eprint.iacr.org/2025/714`）。
- **复现边界**：4-round SM4 optimal differential trail + 5-round SM4 differential hull clustering check。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对 SM4 搜索更利于外围密钥恢复拼接的差分区分器，并分析 5 轮及以上固定端点下的差分聚类（differential hull）增益。
2. 4 轮 SM4 最优单特征概率为 $2^{-6}$（1 个活跃 S 盒），第 5 轮起扩散显著增强。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `sm4_diff.search(4)` 求得 4 轮精确最优差分特征（`probability_log2 = -6.0`），并用 `sm4_hull.estimate(5)` 完成 5 轮差分聚类下界检查。
- **实测验证结果**（`symagent repro-paper li2025sm4diff`）：
  - `sm4_4r_diff_log2`: `-6.0`
  - `sm4_5r_hull_trails`: `1`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- SM4 S 盒最大差分概率为 $4/256 = 2^{-6}$，与 AES S 盒同阶。
- 差分特征搜索与外围密钥恢复猜测代价需联合优化，而非只追最大区分器概率。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2025sm4diff
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/sm4_diff.py`、`src/symagent/analysis/sm4_hull.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_268_li2025_sm4_diff`｜命令：`symagent repro-paper li2025sm4diff`
- **严格边界**：核验 SM4 官方向量与线性变换 L 层单字节精确最小分支数 BN=5 及 5 轮差分搜索接口；不含 19–23 轮完整差分密钥恢复。
- **实测耗时**：`3.213s`
- **实测指标**：
  - `sm4_kat_ok`: `True`
  - `sm4_L_1byte_min_branch`: `5`
  - `sm4_diff_4r_found`: `True`
  - `verified`: `True`
