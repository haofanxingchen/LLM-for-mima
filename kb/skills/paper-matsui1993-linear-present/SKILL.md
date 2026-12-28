---
name: paper-matsui1993-linear-present
description: Paper reproduction playbook for Mitsuru Matsui (EUROCRYPT 1993, matsui1993linear) Linear Cryptanalysis and Piling-Up Lemma verified on 2-round PRESENT-80.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, linear, LAT, piling-up, PRESENT, matsui1993linear]
---

# 论文复现指南：线性密码分析与堆积引理（EUROCRYPT 1993）

## 1. 论文信息与边界声明
- **论文**：Mitsuru Matsui, *"Linear Cryptanalysis Method for DES Cipher"*（EUROCRYPT 1993，库内 slug `matsui1993linear`）。
- **复现范围**：在 2 轮 PRESENT-80 上通过 CP-SAT 搜索最优线性特征（LAT 权重最小化），并用 16 把随机密钥、每密钥 512 个已知明文实测相关性，直接验证 Matsui 堆积引理（Piling-Up Lemma）。
- **严格边界**：复现 2/31 轮 PRESENT 线性区分器与堆积引理实测，不涉及全轮密钥恢复。

## 2. 论文核心思想
1. **线性逼近与偏差/相关性**：寻找明文掩码 $\Gamma_P$、密文掩码 $\Gamma_C$ 与密钥掩码 $\Gamma_K$，使得 $\langle \Gamma_P, P \rangle \oplus \langle \Gamma_C, C \rangle = \langle \Gamma_K, K \rangle$ 成立的概率偏离 $1/2$，记相关性 $c = 2p - 1$。
2. **堆积引理（Piling-Up Lemma）**：在独立轮密钥假设下，$r$ 轮串联线性特征的总相关性近似等于各轮相关性之积 $c = \prod_{i=1}^r c_i$，所需已知明文数据复杂度约为 $O(c^{-2})$。
3. **算法 1 与算法 2**：由外围轮密钥猜测与线性逼近计数恢复密钥比特（已知明文攻击 KPA）。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch8.py::repro_matsui1993_linear`
- **实测结果**：
  - `present_linear.search(2)` 求得 2 轮最优线性特征：`input_mask = 0000000000a00000`、`output_mask = 0020000000200020`，理论相关性 `2^-2.0 = 0.25`（独立 LAT 复核通过）；
  - 在 16 把随机密钥、每把 512 个已知明文上实测平均绝对相关性 `empirical_mean_abs_corr = 0.234131`，与理论值 `0.25` 高度吻合。

## 4. 复现关键要点与易错陷阱
- **必须取每把密钥相关性绝对值再平均**：不同密钥决定 $\langle \Gamma_K, K \rangle$ 的正负号，若把不同密钥下的有符号相关性直接求平均，正负抵消会接近 0。
- **线性壳效应（Linear Hull）**：多轮下同一端点可能存在多条线性特征叠加，导致单特征堆积引理与真实平均平方相关性（ELP）出现偏差。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper matsui1993linear
```
- 实现：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/present_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_278_matsui1993_linear`｜命令：`symagent repro-paper matsui1993linear`
- **严格边界**：精确核验 Matsui DES S5 经典高偏差线性逼近（0x10→0x0F，匹配 12/64、偏差 -20/64）及 PRESENT 3 轮线性 CP-SAT 求解；不含完整 16 轮 DES 2^43 已知明文恢复。
- **实测耗时**：`2.717s`
- **实测指标**：
  - `des_s5_mask_0x10_to_0x0f_matches`: `12`
  - `des_s5_bias_over_64`: `-20`
  - `present_3r_linear_status`: `OPTIMAL`
  - `verified`: `True`
