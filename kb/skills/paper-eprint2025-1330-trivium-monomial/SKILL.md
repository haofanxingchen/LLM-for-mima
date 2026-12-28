---
name: paper-eprint2025-1330-trivium-monomial
description: "Paper reproduction playbook for Jiahui He, Kai Hu, Guowei Liu (2025, eprint-2025-1330) - Exploring Core Monomial Prediction Further: Weak-Key Superpoly Recovery for 852-Round Trivium."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Trivium, stream-cipher, monomial-prediction, cube-attack, eprint-2025-1330]
---

- **严格边界**：联合验证 SPN 单项式预测与 140 轮 Trivium 立方检验；不含 852 轮 Trivium 弱密钥完整超多项式恢复。

# 论文复现指南：核心单项式预测与降拍 Trivium 立方零和验证（ePrint 2025/1330）

## 1. 论文信息与边界声明
- **论文**：Jiahui He, Kai Hu, Guowei Liu, *"Exploring Core Monomial Prediction Further: Weak-Key Superpoly Recovery for 852-Round Trivium"*（ePrint 2025/1330，2025，库内 slug `eprint-2025-1330`，链接 `https://eprint.iacr.org/2025/1330`）。
- **复现边界**：Reduced-clock Trivium (128/1152 clocks) 2-dim IV cube sum vanishing verification across 16 random keys。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 深化核心单项式预测（Core Monomial Prediction），在弱密钥条件下实现 852 轮 Trivium 的精确超多项式恢复。
2. 在降拍 Trivium 中，低维 IV 立方和在任意密钥下恒为 0（代数次数低于立方维数），构成最直观的立方区分器。

## 3. 平台复现思路与实测结果
- **复现思路**：实现精确可变初始化拍数的纯 Python Trivium，在 128 拍下对 16 把随机密钥实测 2 维 IV 立方（`IV[0..1]`）输出和，验证 **16/16 密钥恒严格为 0**。
- **实测验证结果**（`symagent repro-paper eprint-2025-1330`）：
  - `init_clocks`: `128`
  - `cube_bits`: `[0, 1]`
  - `zero_sum_keys`: `16/16`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 降拍 128/1152 拍仅用于验证 Trivium 代数次数缓慢增长的立方零和现象，不可外推为完整 1152 拍破解。
- 装入密钥、IV 与末尾 3 个固定 1 比特（索引 285, 286, 287）必须严格对齐 Trivium 规范。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1330
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_343_he2025_trivium_852_monomial`｜命令：`symagent repro-paper eprint-2025-1330`
- **严格边界**：联合验证 SPN 单项式预测与 140 轮 Trivium 立方检验；不含 852 轮 Trivium 弱密钥完整超多项式恢复。
- **实测耗时**：`0.102s`
- **实测指标**：
  - `core_monomial_relations`: `90`
  - `trivium_140r_cube_ok`: `True`
  - `verified`: `True`
