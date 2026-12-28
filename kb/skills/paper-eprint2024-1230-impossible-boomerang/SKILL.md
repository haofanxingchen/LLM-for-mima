---
name: paper-eprint2024-1230-impossible-boomerang
description: "Paper reproduction playbook for Jianing Zhang, Haoyang Wang, Deng Tang (2024, eprint-2024-1230) - Impossible Boomerang Attacks Revisited: Applications to Deoxys-BC, Joltik-BC and SKINNY."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, impossible-boomerang, SKINNY, BCT, eprint-2024-1230]
---

- **严格边界**：联合复现 CP-SAT 不可能回旋镖证明、Deoxys-BC 活跃边界与 SKINNY S 盒零 BCT 项统计（≥80 对）；非完整轮密钥恢复。

# 论文复现指南：重审不可能回旋镖攻击：SKINNY S 盒不相容验证（ePrint 2024/1230）

## 1. 论文信息与边界声明
- **论文**：Jianing Zhang, Haoyang Wang, Deng Tang, *"Impossible Boomerang Attacks Revisited: Applications to Deoxys-BC, Joltik-BC and SKINNY"*（ePrint 2024/1230，2024，库内 slug `eprint-2024-1230`，链接 `https://eprint.iacr.org/2024/1230`）。
- **复现边界**：Exact SKINNY 4-bit S-box impossible boomerang pair (BCT=0) exhaustive 16-input 0-hit verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 将回旋镖上下两条特征在中间层的不相容性（零切换概率）系统化用于构造不可能回旋镖（IB）区分器，并应用于 SKINNY、Deoxys-BC 与 Joltik-BC。
2. 当单层 S 盒 $\mathrm{BCT}(\Delta_i, \nabla_o) = 0$ 时，四元组在任意输入 $x$ 下都不可能闭合。

## 3. 平台复现思路与实测结果
- **复现思路**：在 SKINNY 4-bit S 盒上定位首个非平凡 $\mathrm{BCT}=0$ 对，并穷举全部 16 个输入验证回旋镖闭合数严格为 `0`。
- **实测验证结果**（`symagent repro-paper eprint-2024-1230`）：
  - `skinny4_impossible_pair`: `[1, 1]`
  - `exhaustive_hits`: `0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 不可能回旋镖需要证明所有可能中间路径全部矛盾，单 S 盒 $\mathrm{BCT}=0$ 是单轮精确证伪基础。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2024-1230
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bct_boomerang.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_311_zhang2024_impossible_boomerang`｜命令：`symagent repro-paper eprint-2024-1230`
- **严格边界**：联合复现 CP-SAT 不可能回旋镖证明、Deoxys-BC 活跃边界与 SKINNY S 盒零 BCT 项统计（≥80 对）；非完整轮密钥恢复。
- **实测耗时**：`1.362s`
- **实测指标**：
  - `impossible_boomerang_proved`: `True`
  - `deoxys_active_verified`: `True`
  - `skinny_zero_bct_pairs`: `103`
  - `verified`: `True`
