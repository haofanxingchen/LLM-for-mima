---
name: paper-bogdanov2011-zero-correlation
description: Paper reproduction playbook for Bogdanov & Rijmen (ePrint 2011/123, bogdanov2011zero) Zero-Correlation Linear Cryptanalysis verified on PRESENT S-box and 1-round PRESENT-80.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, zero-correlation, linear, LAT, PRESENT, bogdanov2011zero]
---

# 论文复现指南：零相关线性密码分析（ePrint 2011/123）

## 1. 论文信息与边界声明
- **论文**：Andrey Bogdanov, Vincent Rijmen, *"Zero-Correlation Linear Cryptanalysis of Block Ciphers"*（ePrint `2011/123` / Designs, Codes and Cryptography，库内 slug `bogdanov2011zero`）。
- **复现范围**：枚举 PRESENT S 盒全部非平凡零相关线性掩码对（`LAT[a][b] == 0`），并在 1 轮 PRESENT-80 上对 16 把随机密钥做穷举检验，验证真实相关性恒严格为 0。
- **严格边界**：复现单轮精确零相关性质与密钥无关性原理，不包含多维零相关（Multidimensional ZC）全码本/高轮密钥恢复。

## 2. 论文核心思想
1. **不可能差分的线性对偶**：经典线性分析找高相关性掩码，而零相关线性分析通过正向与逆向掩码传播的矛盾，证明某对固定输入/输出掩码 $(\alpha, \beta)$ 的线性壳相关性在**任意密钥下恒严格等于 0**。
2. **与随机置换的统计区分**：对随机置换，任意固定掩码对的相关性近似服从均值为 0、方差为 $2^{-n}$ 的分布（几乎不为 0），而零相关区分器相关性恒为 0，在接近全码本或结合多维零相关时可与随机置换区分并用于密钥恢复。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch8.py::repro_bogdanov2011_zero`
- **实测结果**：
  - PRESENT 4-bit S 盒在 `15×15 = 225` 个非平凡掩码对中共有 **93 个精确零相关对**（例如 `(a=1, b=1)`）；
  - 在 1 轮 `PresentCipher` 上固定其他 15 个半字节、遍历第 0 半字节全部 16 个取值，16/16 把随机密钥的实测有符号相关和均严格等于 `0`。

## 4. 复现关键要点与易错陷阱
- **零相关必须是精确恒等 0，不能只靠抽样**：随机抽样噪声为 $O(N^{-1/2})$，无法证明“恰好为 0”；要么在子空间上穷举验证，要么用 SAT/CP-SAT/MILP 证明所有中间特征路径均不存在（UNSAT）。
- **注意掩码通过线性层的转置传播**：线性掩码经过比特置换 $P$ 时按 $(P^{-1})^T = P$ 映射，而在一般矩阵 $M$ 上必须用 $(M^{-1})^T$。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bogdanov2011zero
```
- 实现：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/present_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_280_bogdanov2011_zero_corr`｜命令：`symagent repro-paper bogdanov2011zero`
- **严格边界**：使用 CP-SAT 形式化证明 PRESENT 4 轮严格零相关线性壳（UNSAT）并统计 S 盒零 LAT 掩码对；非全轮多零相关线性密钥恢复。
- **实测耗时**：`0.685s`
- **实测指标**：
  - `present_4r_zero_correlation_proved`: `True`
  - `present_sbox_zero_lat_pairs`: `93`
  - `verified`: `True`
