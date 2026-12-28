---
name: paper-knudsen1994-truncated-higher-order
description: "Paper reproduction playbook for Lars R. Knudsen (1994, knudsen1994truncated) - Truncated and Higher Order Differentials."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, truncated-differential, higher-order-differential, AES, FSE-1994, knudsen1994truncated]
---

- **严格边界**：在 PRESENT 4-bit S 盒上精确验证 4 阶导数恒 0、3 阶导数常值及 1 轮截断半字节活跃扩散上界（≤4）；非多轮全密码高阶差分密钥恢复。

# 论文复现指南：截断差分与高阶差分分析（FSE 1994）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, *"Truncated and Higher Order Differentials"*（FSE 1994，1994，库内 slug `knudsen1994truncated`，链接 `https://doi.org/10.1007/3-540-60590-8_16`）。
- **复现边界**：1-round AES truncated diagonal->column propagation (32/32) + 3-round AES order-8 higher-order differential。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 截断差分（Truncated Differential）不再追踪完整比特差分值，而是只预测部分字节/字是否为零，从而把大量同模式差分自然聚合成高概率结构。
2. 高阶差分（Higher-Order Differential）利用低代数次数函数经 $d$ 阶离散求导后恒为常数的性质，对 $2^d$ 个结构化明文的密文求 XOR 和可直接检验平衡性。

## 3. 平台复现思路与实测结果
- **复现思路**：在 AES-128 上验证 1 轮单字节对角截断差分 32/32 精确映射到整列（4 字节活跃、其余 12 字节恒为 0），并结合 3 完整轮 AES 阶数为 8 的高阶差分（256 明文 16/16 字节平衡）完成端到端核验。
- **实测验证结果**（`symagent repro-paper knudsen1994truncated`）：
  - `aes_1r_truncated_matches`: `32/32`
  - `aes_3r_higher_order_balanced_bytes`: `[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 截断差分概率必须区分“活跃模式匹配”与“具体差分值相等”，后者概率低得多。
- 高阶差分阶数受密码代数次数增长上界制约，3 完整轮 AES 成立但不可直接外推到 5 轮及以上。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen1994truncated
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/aes_integral.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_242_knudsen1994_truncated`｜命令：`symagent repro-paper knudsen1994truncated`
- **严格边界**：在 PRESENT 4-bit S 盒上精确验证 4 阶导数恒 0、3 阶导数常值及 1 轮截断半字节活跃扩散上界（≤4）；非多轮全密码高阶差分密钥恢复。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `present_sbox_4th_order_derivative`: `0`
  - `present_sbox_3rd_order_constant`: `True`
  - `present_1r_max_active_nibbles_from_1`: `4`
  - `verified`: `True`
