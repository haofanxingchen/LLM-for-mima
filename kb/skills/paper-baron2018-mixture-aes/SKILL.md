---
name: paper-baron2018-mixture-aes
description: Paper reproduction playbook for Bar-On et al. (CRYPTO 2018, eprint-2018-527) AES mixture differential / exchange identities verified across 1-4 rounds of AES-128.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, mixture-differential, exchange, CRYPTO-2018, eprint-2018-527]
---

# 论文复现指南：AES 混合差分（Mixture Differential）与交换恒等式（CRYPTO 2018）

## 1. 论文信息与边界声明
- **论文**：Achiya Bar-On, Orr Dunkelman, Nathan Keller, Eyal Ronen, Adi Shamir, *"Improved Key Recovery Attacks on Reduced-Round AES with Practical Data and Memory Complexities"*（CRYPTO 2018，`eprint-2018-527`）。
- **复现范围**：实现 AES 对角/列/混合交换算子，并在 32 组随机密钥与状态上精确验证 Lemma 1（1 轮对角→列）、Lemma 2（1 轮列→混合）、Theorem 1（2 轮对角→混合）以及 4 完整轮交换差分恒等式。
- **严格边界**：验证的是 1–4 轮 AES 的精确结构恒等式，**不是**完整 10 轮黑盒 AES 破解；公开 5 轮混合差分攻击复杂度为 $2^{21.5}$、6 轮为区分器级。

## 2. 论文核心思想
1. **Mixture Differential（混合差分）**：给定一对明文 $(P_1, P_2)$，将两者按特定对角/列坐标互换构造出新的配对 $(P_3, P_4)$（称为 mixture pair）。在 AES 的字节级 S-box + ShiftRows + MixColumns 结构下，前 2 轮的状态交换与轮函数严格满足代数可交换性。
2. **4 轮精确交换差分关系**：由于 2 轮正向与 2 轮逆向均保持混合交换结构，任意明文对及其 mixture 对经 4 完整轮 AES 加密后，在列空间中满足精确的零差分/线性相关性约束（与密钥无关）。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_reproductions.py::repro_baron2018_mixture`
- **实测结果**（`trials = 32, seed = 42`）：
  - `lemma1_matches = 32/32`
  - `lemma2_matches = 32/32`
  - `theorem1_matches = 32/32`
  - `four_round_relation_matches = 32/32`
  - 所有结构恒等式 100% 精确匹配（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须采用完整轮（含 MixColumns）检验 4 轮关系**：如果误用无 MixColumns 的末轮版本，列混合空间会被破坏，Theorem 1 与 4 轮恒等式将失效。
- **结构恒等式 ≠ 高轮概率事件**：4 轮交换恒等式本身精确成立，但利用其触发非平凡零列事件的 5 轮攻击仍需付出约 $2^{-24} \sim 2^{-32}$ 的概率代价，不可直接外推到 10 轮。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2018-527
```
- 实现：`src/symagent/analysis/paper_reproductions.py`、`src/symagent/analysis/aes_mixture_exchange.py`
