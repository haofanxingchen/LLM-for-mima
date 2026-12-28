---
name: paper-biryukov1999-slide-attack
description: Paper reproduction playbook for Biryukov & Wagner (FSE 1999, biryukov1999slide) Slide Attacks - positive key recovery on a 16-round periodic-key SPN and negative contrast on AES-128.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, slide-attack, self-similarity, AES, SPN, FSE-1999, biryukov1999slide]
---

# 论文复现指南：滑动攻击（Slide Attacks，FSE 1999）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, David Wagner, *"Slide Attacks"*（FSE 1999，DOI `10.1007/3-540-48519-8_18`，库内 slug `biryukov1999slide`）。
- **复现范围**：
  1. **正例复现**：在 16 轮周期密钥 16-bit SPN（重复相同轮密钥、无轮常数）上用生日悖论寻找滑动对（slid pair）并端到端恢复完整 16-bit 主密钥；
  2. **反例对照**：在标准 AES-128 上通过 `aes_self_similarity` 审计 Rcon 轮常数如何破坏周期性（仅存在 10 个单相邻轮密钥相等弱密钥，最大连续相等数 2，无法迁移滑动攻击）。
- **严格边界**：正例密钥恢复针对的是周期密钥玩具 SPN，而非标准 AES-128。

## 2. 论文核心思想
1. **轮数无关的攻击范式**：当分组密码由完全相同的轮函数 $F_K$ 重复 $R$ 次构成（$E_K = F_K^R$）时，无论 $R$ 有多大（16 轮甚至 1000 轮），只要通过生日悖论在约 $2^{n/2}$ 个明密文对中找到一对**滑动对（Slid Pair）**满足 $P' = F_K(P)$，则必然同时满足 $C' = F_K(C)$。
2. **退化为单轮攻击**：由 $(P, P')$ 与 $(C, C')$ 即可直接按“仅 1 轮密码”求解轮密钥 $K$，彻底绕过加密轮数。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch10.py::repro_biryukov1999_slide`
- **实测结果**：
  - **16 轮周期密钥 16-bit SPN**：采样 700 个已知明密文对，利用单轮逆变换 $K = P \oplus (S \circ P_{\text{layer}})^{-1}(P')$ 筛选并用 $F_K(C) = C'$ 校验，成功恢复完整主密钥 `true_key = 0xa3b1 == recovered_key = 0xa3b1`；
  - **AES-128 对照**：由于每轮 Rcon 互异且末轮无 MixColumns，10 轮密钥编排严格非周期；单步不动点 $K_{r-1}=K_r$ 在全 $2^{128}$ 密钥空间中恰好只有 `10` 个弱密钥（占比 $2^{-124.68}$），滑动攻击不可迁移（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **生日样本量不能卡在临界值**：16-bit 分组下 $2^{n/2}=256$ 时漏检概率仍较高，实际取 `~2.7 × 2^(n/2) = 700` 个样本可使命中滑动对的概率超过 99.6%。
- **轮常数与末轮不对称是防滑动攻击的核心设计**：对比正反两个实验，可以清晰展示为什么现代分组密码几乎都引入非周期轮常数（Rcon）。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov1999slide
```
- 实现：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/aes_self_similarity.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_354_biryukov1999_slide`｜命令：`symagent repro-paper biryukov1999slide`
- **严格边界**：在任意轮数（100 轮）同轮函数 16-bit SPN 上以单组滑移对 (P,P') 100% 恢复秘密密钥 0xBEEF，演示轮数无关滑移攻击原理。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `cipher_rounds`: `100`
  - `recovered_key_from_slid_pair`: `0xbeef`
  - `matches_secret_key`: `True`
  - `verified`: `True`
