---
name: paper-present2024-linear-kr
description: "Paper reproduction playbook for Wenhui Wu, Muzhou Li, Meiqin Wang (2024, curated-2024-present-linear-key-recovery) - Improved Linear Key Recovery Attacks on PRESENT."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, linear, key-recovery, LAT, curated-2024-present-linear-key-recovery]
---

- **严格边界**：求解 PRESENT 3 轮线性 CP-SAT 模型并在真实 PresentCipher 上实测 1 轮最优线性逼近强相关性；不含 26–28 轮完整线性密钥恢复。

# 论文复现指南：PRESENT 改进线性密钥恢复与 3 轮最优特征（2024）

## 1. 论文信息与边界声明
- **论文**：Wenhui Wu, Muzhou Li, Meiqin Wang, *"Improved Linear Key Recovery Attacks on PRESENT"*（IEEE Transactions on Information Theory 70(12)，2024，库内 slug `curated-2024-present-linear-key-recovery`，链接 `https://eprint.iacr.org/2024/113`）。
- **复现边界**：3-round PRESENT-80 optimal linear characteristic & independent LAT verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 结合 PRESENT 极强的线性壳聚集特性与 FFT/部分和外围密钥恢复，持续改进 PRESENT-80/128 的高轮数线性密钥恢复复杂度。
2. 单特征精确搜索是构造固定端点线性壳与外围恢复计划的起点。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `present_linear.search(3)` 求得 3 轮 PRESENT-80 精确最优线性特征并经独立 LAT/pLayer 复核。
- **实测验证结果**（`symagent repro-paper curated-2024-present-linear-key-recovery`）：
  - `present_3r_corr_log2`: `-4.0`
  - `active_sboxes`: `3`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- PRESENT 线性攻击威力主要来自多路径线性壳叠加，单特征概率仅作为下界起点。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-present-linear-key-recovery
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/present_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_287_wu2024_present_linear_kr`｜命令：`symagent repro-paper curated-2024-present-linear-key-recovery`
- **严格边界**：求解 PRESENT 3 轮线性 CP-SAT 模型并在真实 PresentCipher 上实测 1 轮最优线性逼近强相关性；不含 26–28 轮完整线性密钥恢复。
- **实测耗时**：`2.744s`
- **实测指标**：
  - `present_3r_linear_status`: `OPTIMAL`
  - `best_1r_mask_in`: `0x1`
  - `best_1r_mask_out`: `0x100000001`
  - `emp_1r_abs_corr`: `0.4883`
  - `verified`: `True`
