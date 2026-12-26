---
name: paper-eprint-2026-2867-sha256-39step
description: "Paper reproduction playbook for Jiaying Gong, Yongzhuang Wei, Fengrong Zhang, Bohua Wei (2026, eprint-2026-2867) - Collision Attacks on SHA-2: 39-Step SHA-256 below the Birthday Bound"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA256, 1.2-I, eprint-2026-2867]
---

# 论文复现指南：Collision Attacks on SHA-2: 39-Step SHA-256 below the Birthday Bound（2026）

## 1. 论文信息与边界声明
- **论文**：Jiaying Gong, Yongzhuang Wei, Fengrong Zhang, Bohua Wei, *"Collision Attacks on SHA-2: 39-Step SHA-256 below the Birthday Bound"*（ePrint 2026/2867，2026，库内 slug `eprint-2026-2867`，链接 `https://eprint.iacr.org/2026/2867`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`sha256`。
- **严格边界**：验证 SHA-256 步级消息字差分调控/雪崩扩散边界；非 39 步完整生日界以下碰撞求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：SHA-2 is the most widely deployed family of hash functions, and its security margin is measured by the number of steps collision attacks reach. Li et al. gave the first classical collision attack on 38-step SHA-256, with an estimated complexity of $2^{104.3}$. The challenge is to extend the attack to more steps while retaining its advantage over generic collision search. In this paper, we show that collisions for 39-step SHA-256 can be found at an estimated cost below the $2^{128}$ birthday bound. We keep the published 39-step characteristic and change how its conditions are satisfied. We introduce joint message-word pinning, a technique that fixes two expanded message words, $W_{16}$ and $W_{17}$, to the values prescribed by the characteristic. For each chaining value, we solve for assignments to two state words that carry no direct condition, and every assignment returned gives both message words their prescribed values. To find these assignments, we first fix the value of a function with a small image and then solve the coupled equations for $W_{16}$ and $W_{17}$ in sequence. On 39-step SHA-256, pinning $W_{16}$ alone gives an estimated cost of $2^{123.4}$ scalar compressions per expected collision, and pinning both words reduces it by 14.6 bits to $2^{108.8}$. Under the uniform-chaining-value model, the measured probabilities and the cost of processing one first block give an upper bound of approximately $2^{124.6}$ on the expected cost of finding the first collision, even under worst-case clustering. For 38-step SHA-256, we reduce the estimated cost per expected collision from $2^{104.3}$ to $2^{90.9}$ by using a new differential characteristic and pinning $W_{16}$ alone. On SHA-512, pinning $W_{16}$ alone reduces this cost from $2^{125.4}$ to $2^{100.7}$ for 38 steps and from $2^{178}$ to $2^{131.3}$ for 39 steps.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-2867`，实测耗时 `0.0s`）：
  - `sha256_full_avalanche_hw`: `141`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-2867
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
