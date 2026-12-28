---
name: paper-eprint2020-346-xoodoo
description: "Paper reproduction playbook for Fukang Liu, Takanori Isobe, Willi Meier, Zhonghao Yang (2020, eprint-2020-346) - Algebraic Attacks on Round-Reduced Keccak/Xoodoo."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Xoodoo, permutation, chi, differential, eprint-2020-346]
---

- **严格边界**：精确验证 Xoodoo 3-bit χ 层的正逆向代数次数均为 2 及全 8 元素输入输出双零和划分性质；非 12 轮完整 Xoodoo 零和区分器。

# 论文复现指南：Xoodoo 384-bit 置换降轮分析（ePrint 2020/346）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Takanori Isobe, Willi Meier, Zhonghao Yang, *"Algebraic Attacks on Round-Reduced Keccak/Xoodoo"*（ePrint 2020/346，2020，库内 slug `eprint-2020-346`，链接 `https://eprint.iacr.org/2020/346`）。
- **复现边界**：Xoodoo 384-bit permutation 3-bit chi 1-round differential trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Xoodoo 是 Keccak 团队设计的 384-bit 轻量级置换（3×4×32 比特平面），采用 3-bit 二次 $\chi$ 非线性层与轻量 $\theta/\rho$ 线性扩散，用于 Xoodyak（NIST LWC 决赛方案）。
2. 其 3-bit $\chi$ 代数次数仅 2，便于开展降轮差分、线性与代数分析。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `xoodoo_trail.search(1)` 对 Xoodoo 384-bit 置换（128 个 3-bit $\chi$ S 盒 + $\theta/\rho$）完成 1 轮精确差分特征搜索与独立复核。
- **实测验证结果**（`symagent repro-paper eprint-2020-346`）：
  - `diff_1r_prob_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 3-bit $\chi$ 的最大非平凡差分概率高达 $2^{-2}$，安全余量高度依赖 $\theta$ 列奇偶混合的快速雪崩。
- 1 轮验证不代表 12 轮完整 Xoodoo 置换存在弱点。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2020-346
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/xoodoo_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_317_liu2020_xoodoo_zerosum`｜命令：`symagent repro-paper eprint-2020-346`
- **严格边界**：精确验证 Xoodoo 3-bit χ 层的正逆向代数次数均为 2 及全 8 元素输入输出双零和划分性质；非 12 轮完整 Xoodoo 零和区分器。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `xoodoo_chi3_fwd_deg`: `2`
  - `xoodoo_chi3_inv_deg`: `2`
  - `chi3_zerosum_in_out`: `[0, 0]`
  - `verified`: `True`
