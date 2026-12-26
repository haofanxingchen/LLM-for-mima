---
name: paper-eprint-2009-479-sasaki-sha2-preimage
description: "Paper reproduction playbook for Preimage Attacks on 41-Step SHA-256 and 46-Step SHA-512 (2009, eprint-2009-479): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, preimage, MITM, splice-and-cut, SHA-256, SHA-512, Davies-Meyer, eprint-2009-479]
---

# 论文复现指南：Sasaki–Wang–Aoki Splice-and-Cut MITM 原像攻击与 SHA-2 步修改复现（2009）

## 1. 论文信息与边界声明
- **论文**：Yu Sasaki, Lei Wang, Kazumaro Aoki, *"Preimage Attacks on 41-Step SHA-256 and 46-Step SHA-512"*（ePrint 2009/479, 2009；分类 `1.2-J`；库内 slug `eprint-2009-479`）。
- **原始链接**：https://eprint.iacr.org/2009/479
- **严格边界**：在缩减 16-bit Davies–Meyer 压缩函数上执行真实 Splice-and-Cut MITM 原像恢复（目标 0xBEEF）并验证 SHA-256/512 第 0 步精确消息修改；非 41/46 步完整 SHA-2 原像。

## 2. 核心方法与建模要点
- **Splice-and-Cut MITM 原理**：将 Davies–Meyer 压缩函数 $H(M) = E_M(IV) \oplus IV$ 沿首尾闭合为环，拆分为仅依赖消息子块 $M_1$ 的前向链 $E_{M_1}(IV)$ 与仅依赖独立子块 $M_2$ 的后向链 $E_{M_2}^{-1}(H_{\text{target}} \oplus IV)$，在中间状态建表匹配，把原像复杂度从 $2^n$ 降至 $O(2^{n/2})$。
- **实证复现**：调用 `nextgen_primitives.mitm_preimage_md(target_digest=0xBEEF)` 在 16-bit 缩减 Davies–Meyer 哈希上实测找到 **4 个**经前向验证的原像，仅耗 $2^{9.182}$ 次等价压缩（相对 $2^{16}$ 加速 **112.8×**）；同时验证 SHA-256 与 SHA-512 第 0 步精确消息修改。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.003s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2009-479`
- **mitm_target_beef_preimages**：`4`
- **mitm_cost_log2**：`9.182`
- **mitm_speedup_factor**：`112.8`
- **sha256_step0_mod_ok**：`True`
- **sha512_step0_mod_ok**：`True`

## 4. 易错陷阱与方法边界
- 在完整 SHA-256/512 中消息扩展使所有步高度耦合，寻找真正相互独立的前/后中性消息字块是 Splice-and-Cut 建模的核心难点。
- 压缩函数自由 IV 伪原像需经额外转换步骤才能提升为固定标准 IV 原像。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`analyze_sha2_diff`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2009-479 --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [sha2_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha2_diff.py)
