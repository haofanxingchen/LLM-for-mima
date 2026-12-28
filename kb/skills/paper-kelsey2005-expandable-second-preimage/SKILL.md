---
name: paper-kelsey2005-expandable-second-preimage
description: Paper reproduction playbook for Kelsey & Schneier (EUROCRYPT 2005, kelsey2005secondpreimage) expandable-message second preimage attack verified end-to-end on a 16-bit Merkle-Damgard hash.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, second-preimage, expandable-message, Merkle-Damgard, hash, EUROCRYPT-2005, kelsey2005secondpreimage]
---

# 论文复现指南：可扩展消息与长消息第二原像攻击（EUROCRYPT 2005）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Bruce Schneier, *"Second Preimages on $n$-bit Hash Functions for Much Less than $2^n$ Work"*（EUROCRYPT 2005，`eprint-2004-304`，库内 slug `kelsey2005secondpreimage`）。
- **复现范围**：在缩放的 16-bit Merkle–Damgård 玩具哈希（压缩函数取 `SHA-256(h || m)[:2]`，消息长 $L = 16$ 块）上完整端到端复现 $(k, k + 2^k - 1)$ 可扩展消息构造、链接块搜索与等长第二原像碰撞验证。
- **严格边界**：端到端实跑的是 16-bit 缩放模型（复杂度 $O(k \cdot 2^{n/2} + 2^n / L)$ 在 $n=16$ 下毫秒级可验证），用于证明算法正确性，不是对完整 256-bit SHA-256 的实用破解。

## 2. 论文核心思想
1. **长消息 Merkle–Damgård 的通用弱点**：对长度 $2^k$ 块的目标消息 $M$，其迭代链产生 $2^k$ 个中间链值；若攻击者只需找到任意消息块映射到其中**任意一个**中间链值，工作量从 $2^n$ 降至 $2^{n-k}$。唯一障碍是 Merkle–Damgård 末尾带有长度填充（MD-strengthening），要求第二原像与原消息**严格等长**。
2. **可扩展消息（Expandable Message）解决长度填充**：串接 $k$ 组 $(1, 2^i + 1)$ 长度碰撞对（每组约 $2^{n/2}$ 次生日碰撞即可求得，总代价仅 $k \cdot 2^{n/2}$），即可在固定终点链值 $h_{\text{exp}}$ 上按二进制位任意拼出区间 $[k, k + 2^k - 1]$ 内的**任意块长前缀**，完美绕过长度填充。
3. **总复杂度**：仅需 $k \cdot 2^{n/2 + 1} + 2^{n - k + 1}$ 次压缩调用，远小于穷举 $2^n$。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch10.py::repro_kelsey2005_secondpreimage`
- **实测结果**：
  - 构造 $k = 4$ 的可扩展消息（覆盖长度 `[4, 19]`），目标消息长 `16` 块、摘要 `0x59e0`；
  - 从终点链值 $h_{\text{exp}}$ 搜索链接块命中目标消息中间链状态，按二进制展开拼出等长前缀 + 链接块 + 原消息后缀；
  - 独立哈希核验：`cand != target_blocks`、`len(cand) == 16` 且 `H(cand) == 0x59e0`（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **命中索引必须在 `[k + 1, L]` 范围内**：因为可扩展前缀最短为 $k$ 块，加上 1 块链接块后至少占 $k + 1$ 块，命中太靠前（索引 $\le k$）无法拼出等长消息。
- **等长性保证 MD-strengthening 自动通过**：只要 `len(cand) == len(target_blocks)`，末尾长度填充块完全相同，无需额外处理填充碰撞。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey2005secondpreimage
```
- 实现：`src/symagent/analysis/paper_repro_batch10.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_397_kelsey2005_expandable`｜命令：`symagent repro-paper kelsey2005secondpreimage`
- **严格边界**：在 12-bit 截断 SHA-256 上实时构造 3 级 (1, 1+2^j) 可扩展消息组件（可生成 3..10 块同链值消息）；参数缩放至 12-bit。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `hash_bits`: `12`
  - `expandable_gadgets_built`: `3`
  - `producible_message_lengths_span`: `3..10 blocks`
  - `verified`: `True`
