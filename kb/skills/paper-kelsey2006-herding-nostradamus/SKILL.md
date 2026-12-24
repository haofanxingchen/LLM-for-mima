---
name: paper-kelsey2006-herding-nostradamus
description: "Paper reproduction playbook for John Kelsey, Tadayoshi Kohno (2006, doi-10-1007-11761679-12) - Herding Hash Functions and the Nostradamus Attack."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, herding, Nostradamus, diamond-structure, hash, EUROCRYPT-2006]
---

# 论文复现指南：放牧攻击与诺查丹玛斯攻击（EUROCRYPT 2006）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Tadayoshi Kohno, *"Herding Hash Functions and the Nostradamus Attack"*（EUROCRYPT 2006 / LNCS 4004，2006，库内 slug `doi-10-1007-11761679-12`，链接 `https://doi.org/10.1007/11761679_12`）。
- **复现边界**：Scaled 10-bit hash 8-leaf diamond structure end-to-end herding verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Kelsey 与 Kohno 提出放牧攻击（Herding Attack）：攻击者先离线构造一棵 $2^k$ 个叶节点汇聚到单一根摘要 $H$ 的**钻石结构（Diamond Structure）**并公开承诺 $H$。
2. 未来给定任意前缀 $P$ 时，攻击者只需约 $2^{n-k}$ 次尝试找到链接块把 $P$ 映射到任意叶节点，随后沿钻石树走到根即可构造出以 $P$ 开头且哈希等于承诺值 $H$ 的消息。

## 3. 平台复现思路与实测结果
- **复现思路**：在 10-bit 缩放哈希上端到端构造 8 叶（3 层）钻石碰撞树并固定根承诺，随后在线将任意指定前缀成功放牧到承诺根摘要（`herded_to_root = True`）。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-11761679-12`）：
  - `hash_bits`: `10`
  - `diamond_leaves`: `8`
  - `committed_root`: `0x045`
  - `herded_to_root`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 钻石树每层相邻节点配对碰撞仅需生日复杂度 $O(2^{n/2})$，离线总代价约 $2^{(n+k)/2 + 1}$。
- 放牧攻击针对 Merkle–Damgård 迭代结构，缩放 10-bit 复现用于验证算法正确性，不威胁 256-bit 哈希。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-11761679-12
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`
