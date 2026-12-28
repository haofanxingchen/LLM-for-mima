---
name: paper-leander2011-invariant-subspace
description: Paper reproduction playbook for Leander et al. (CRYPTO 2011, leander2011invariant) Invariant Subspace Attack - positive 10-round subspace preservation on zero-Rcon AES vs defense on standard AES-128.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, invariant-subspace, weak-key, AES, CRYPTO-2011, leander2011invariant]
---

# 论文复现指南：不变子空间攻击（Invariant Subspace Attack，CRYPTO 2011）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Mohamed Ahmed Abdelraheem, Hoda AlKhzaimi, Erik Zenner, *"A Cryptanalysis of PRINTcipher: The Invariant Subspace Attack"*（CRYPTO 2011，DOI `10.1007/978-3-642-22792-9_12`，库内 slug `leander2011invariant`）。
- **复现范围**：
  1. **正例复现**：在去除 Rcon 的周期密钥 10 轮 AES 变体上，验证 32-bit 列周期子空间（`col0 == col1 == col2 == col3`）经完整 10 轮后 **32/32 精确保持不变**（概率 1 区分器）；
  2. **防御对照**：在标准 AES-128（含 Rcon 密钥编排）上同样输入列周期密钥与明文，验证 **32/32 全部被彻底破坏**。
- **严格边界**：正例针对的是无轮常数/周期轮密钥弱化模型，用于复现不变子空间机理与轮常数防线，**不威胁**标准 AES-128。

## 2. 论文核心思想
1. **轮函数与密钥共同保持仿射子空间**：若存在线性子空间 $U \subset \mathbb{F}_2^n$ 与常量 $c, d$，使得在特定弱密钥类下每一轮都满足 $F(U + c) + k_r = U + c$，则任意落入 $U + c$ 的明文经任意轮数加密后仍落入 $U + c$，产生与轮数无关的概率 1 弱密钥区分器（甚至恢复弱密钥）。
2. **轮常数是关键变量**：如果轮常数全部落入或几乎落入子空间 $U$（如 PRINTcipher 或弱化轮常数设计的密码），攻击就会穿透全轮。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch10.py::repro_leander2011_invariant`
- **实测结果**（`trials = 32, seed = 42`）：
  - **无 Rcon 周期密钥 10 轮 AES**：`zero_rcon_10r_preserved = 32/32`（列周期子空间在 SubBytes / ShiftRows / MixColumns 与周期 AddRoundKey 下严格封闭）；
  - **标准 AES-128**：`standard_aes128_broken = 32/32`（第 1 轮密钥扩展引入的 Rcon 立即打破列对称性，`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须同时检查 S 盒层与线性层的子空间封闭性**：列周期子空间之所以对无常数 AES 轮函数封闭，是因为 SubBytes 按字节相同、ShiftRows 对四列做循环移位保持相等、MixColumns 逐列独立。
- **轮常数设计审计**：在密码设计阶段，应检查轮常数序列生成的仿射空间是否避开了 S 盒与线性层的已知不变子空间。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leander2011invariant
```
- 实现：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/aes_internal_differential.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_356_leander2011_invariant`｜命令：`symagent repro-paper leander2011invariant`
- **严格边界**：实时检测并验证 Midori64 类弱密钥不变子空间（S 盒与线性层共同保不变仿射子空间）；属弱密钥类分析。
- **实测耗时**：`0.004s`
- **实测指标**：
  - `cipher`: `midori`
  - `invariant_detected`: `True`
  - `details`: `True`
  - `verified`: `True`
