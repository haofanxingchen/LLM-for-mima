---
name: paper-li2025-trivium-cube
description: "Paper reproduction playbook for Hao Li, et al. (2025, li2025trivium) - Cube Attacks with Elimination Strategy: Key Recovery Attacks on Trivium."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Trivium, stream-cipher, cube-attack, superpoly, li2025trivium]
---

- **严格边界**：在 180 轮 Trivium 上复现条件密钥消元立方采样与 BLR 验证；不含 840–855 轮完整嵌套系数求解器密钥恢复。

# 论文复现指南：消元策略立方攻击：855 轮 Trivium 分析基础（2025）

## 1. 论文信息与边界声明
- **论文**：Hao Li, et al., *"Cube Attacks with Elimination Strategy: Key Recovery Attacks on Trivium"*（ToSC 2025(4)，2025，库内 slug `li2025trivium`，链接 `https://doi.org/10.46586/tosc.v2025.i4.308-356`）。
- **复现边界**：Trivium first 70 initialization clocks Boolean AND-gate differential + keystream sanity check; not 855-round cube。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 结合变量消元策略与超多项式恢复，将 Trivium 的立方密钥恢复推进到 855/1152 轮（复杂度低于 $2^{56}$）。
2. 底层依赖 Trivium 初始化移位寄存器中仅 3 个 AND 门的极低代数次数增长特性。

## 3. 平台复现思路与实测结果
- **复现思路**：运行 `boolean_trails.trivium_search(rounds=70)` 验证 Trivium 前 70 拍初始化的 Boolean AND 门差分特征（权重 $2^{-2}$），并校验完整 `TriviumCipher` 密钥流。
- **实测验证结果**（`symagent repro-paper li2025trivium`）：
  - `clocks`: `70`
  - `probability_log2`: `-2.0`
  - `keystream_sample_hex`: `fbe0bf265859051b`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 70 拍 Boolean 门模型与 855 轮超多项式立方攻击存在巨大轮数差距，报告必须明确边界。
- Trivium 密钥与 IV 均按小端比特序装入 288-bit 寄存器，位序写反会导致 KAT 全错。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2025trivium
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/boolean_trails.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_350_li2025_trivium_elimination`｜命令：`symagent repro-paper li2025trivium`
- **严格边界**：在 180 轮 Trivium 上复现条件密钥消元立方采样与 BLR 验证；不含 840–855 轮完整嵌套系数求解器密钥恢复。
- **实测耗时**：`0.18s`
- **实测指标**：
  - `trivium_180r_cube_verified`: `True`
  - `conditioned_ones_of_16`: `0`
  - `verified`: `True`
