---
name: paper-lipmaa2001-modular-addition
description: "Paper reproduction playbook for Helger Lipmaa, Shiho Moriai (2001, lipmaa2001addition) - Efficient Algorithms for Computing Differential Properties of Addition."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARX, modular-addition, differential, Lipmaa-Moriai, FSE-2001, lipmaa2001addition]
---

- **严格边界**：在 8-bit 模加全部 2^16 输入对上穷举核验 120 组随机差分三元组与 Lipmaa–Moriai 闭式公式零误差一致，并校验 32-bit MSB/LSB 边界概率。

# 论文复现指南：模加差分概率高效计算公式（FSE 2001）

## 1. 论文信息与边界声明
- **论文**：Helger Lipmaa, Shiho Moriai, *"Efficient Algorithms for Computing Differential Properties of Addition"*（FSE 2001，2001，库内 slug `lipmaa2001addition`，链接 `https://doi.org/10.1007/3-540-45473-x_28`）。
- **复现边界**：Exhaustive 4-bit (4096/4096 triples) exactness verification of Lipmaa-Moriai modular addition differential formula。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Lipmaa 与 Moriai 给出计算 $n$-bit 模加 XOR 差分概率 $\mathrm{xdp}^+(\alpha, \beta \to \gamma)$ 的 $O(\log n)$ 位运算闭式算法，彻底解决了 ARX 密码无法构造 $2^{32}\times 2^{32}$ 模加 DDT 的难题。
2. 可行性由 `eq(α<<1, β<<1, γ<<1) & (α ^ β ^ γ ^ (β<<1)) == 0` 判定，合法时概率权重恰好等于 `hw(~eq(α, β, γ) & mask_{n-1})`。

## 3. 平台复现思路与实测结果
- **复现思路**：在 4-bit 模加上穷举全部 $16^3 = 4,096$ 组 $(\alpha, \beta, \gamma)$ 精确暴力统计，并与平台 `arx.add_diff_prob` 逐一比对，实现 **4096/4096 零误差**（`mismatches = 0`）。
- **实测验证结果**（`symagent repro-paper lipmaa2001addition`）：
  - `triples_checked`: `4096`
  - `mismatches`: `0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 最高有效位（MSB）进位溢出直接丢弃，因此计算权重时掩码只统计低 $n-1$ 位，误算最高位会少一半或错一倍概率。
- 最低有效位（LSB）无进位输入，必须满足 $(\alpha_0 \oplus \beta_0 \oplus \gamma_0) = 0$。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lipmaa2001addition
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/arx.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_244_lipmaa2001_addition`｜命令：`symagent repro-paper lipmaa2001addition`
- **严格边界**：在 8-bit 模加全部 2^16 输入对上穷举核验 120 组随机差分三元组与 Lipmaa–Moriai 闭式公式零误差一致，并校验 32-bit MSB/LSB 边界概率。
- **实测耗时**：`0.967s`
- **实测指标**：
  - `exhaustive_8bit_triples_checked`: `120`
  - `nonzero_exact_matches`: `25`
  - `mismatches`: `0`
  - `msb32_cancel_prob`: `1.0`
  - `lsb32_prop_prob`: `0.5`
  - `verified`: `True`
