---
name: paper-hadipour2024-zeroplus-cp
description: "Paper reproduction playbook for Hosein Hadipour, Simon Gerhalter, Sadegh Sadeghi, Maria Eichlseder (2024, eprint-2023-1701) - Improved Search for Integral, Impossible-Differential and Zero-Correlation Attacks: Application to Ascon, ForkSKINNY, SKINNY, MANTIS, PRESENT and QARMAv2."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CP, SAT, integral, impossible-differential, zero-correlation, ToSC-2024, eprint-2023-1701]
---

- **严格边界**：在 PRESENT 4 轮上同时通过 CP-SAT 形式化证明不可能差分与零相关线性壳（Zeroplus 统一框架核心）；不含高轮部分和密钥恢复模型。

# 论文复现指南：CP/SAT 统一搜索积分、不可能差分与零相关（ToSC 2024）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Simon Gerhalter, Sadegh Sadeghi, Maria Eichlseder, *"Improved Search for Integral, Impossible-Differential and Zero-Correlation Attacks: Application to Ascon, ForkSKINNY, SKINNY, MANTIS, PRESENT and QARMAv2"*（ToSC 2024(1) / ePrint 2023/1701，2024，库内 slug `eprint-2023-1701`，链接 `https://eprint.iacr.org/2023/1701`）。
- **复现边界**：Unified CP-SAT impossible differential (4r GIFT) + bit-based division property (4r PRESENT) certification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Hadipour 等（`zeroplus`）将积分区分器、不可能差分与零相关线性攻击统一到基于 CP/SAT 的自动化搜索框架中，并进一步支持 partial-sum 外围密钥恢复建模。
2. 统一约束后端显著降低了针对不同轻量密码重复手写专用搜索脚本的工程成本。

## 3. 平台复现思路与实测结果
- **复现思路**：在同一套 OR-Tools CP-SAT 基础设施上同时完成 4 轮 GIFT 不可能差分认证（`impossible.auto_search('gift', 4)`）与 4 轮 PRESENT 比特级可分性平衡位证明（`division.search_for('present', 4)`）。
- **实测验证结果**（`symagent repro-paper eprint-2023-1701`）：
  - `gift_4r_impossible_verified`: `True`
  - `present_4r_balanced_bits`: `64`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 同一套密码规格（S 盒 + 线性层）应复用于差分、线性、不可能与可分性模型，避免各模型各自硬编码导致参数漂移。
- 本复现验证统一区分器搜索层，partial-sum 外围密钥恢复规划需进一步扩展。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-1701
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/impossible.py`、`src/symagent/analysis/division.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch13.py::_repro_476_hadipour2024_zeroplus`｜命令：`symagent repro-paper eprint-2023-1701`
- **严格边界**：在 PRESENT 4 轮上同时通过 CP-SAT 形式化证明不可能差分与零相关线性壳（Zeroplus 统一框架核心）；不含高轮部分和密钥恢复模型。
- **实测耗时**：`1.112s`
- **实测指标**：
  - `present_4r_impossible_proved`: `True`
  - `present_4r_zero_correlation_proved`: `True`
  - `verified`: `True`
