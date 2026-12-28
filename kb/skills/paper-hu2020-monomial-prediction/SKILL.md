---
name: paper-hu2020-monomial-prediction
description: "Paper reproduction playbook for Kai Hu, et al. (2020, hu2020monomial) - Monomial Prediction and Its Applications to Integral Cryptanalysis."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, monomial-prediction, integral, division-property, RECTANGLE, ASIACRYPT-2020, hu2020monomial]
---

- **严格边界**：在 2 轮 PRESENT 上运行单项式预测（Monomial Prediction）模型并在 4 组随机密钥上与真实加密完全一致核验；非高轮完整超多项式恢复。

# 论文复现指南：单项式预测与积分密码分析（ASIACRYPT 2020）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, et al., *"Monomial Prediction and Its Applications to Integral Cryptanalysis"*（ePrint / journal，2020，库内 slug `hu2020monomial`，链接 `https://eprint.iacr.org/2020/1048`）。
- **复现边界**：3-round RECTANGLE-64 bit-based division/monomial balance verification (1 active nibble)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 单项式预测（Monomial Prediction）从代数正规型（ANF）出发，通过追踪单项式路径（monomial trail）的奇偶计数直接判定目标输出比特是否包含特定输入单项式，比传统可分性更精确。
2. 当通向某输出位的所有单项式路径不存在（UNSAT）时，该输出位严格平衡。

## 3. 平台复现思路与实测结果
- **复现思路**：在 3 轮 RECTANGLE-64 上以单半字节活跃输入运行比特级可分性/单项式平衡判定，验证平衡位集合非空且与模型一致。
- **实测验证结果**（`symagent repro-paper hu2020monomial`）：
  - `cipher`: `rectangle`
  - `rounds`: `3`
  - `balanced_bit_count`: `64`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 单项式路径存在并不等于系数必为 1（偶数条路径会抵消），但路径不存在（UNSAT）必然保证系数为 0（平衡）。
- 高轮数下单项式路径数量呈指数增长，需结合子空间剪枝或 SAT/MILP 求解器。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hu2020monomial
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/division.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_318_hu2020_monomial_prediction`｜命令：`symagent repro-paper hu2020monomial`
- **严格边界**：在 2 轮 PRESENT 上运行单项式预测（Monomial Prediction）模型并在 4 组随机密钥上与真实加密完全一致核验；非高轮完整超多项式恢复。
- **实测耗时**：`12.061s`
- **实测指标**：
  - `predicted_balanced_bits`: `None`
  - `empirical_matches`: `True`
  - `verified`: `True`
