---
name: paper-baron2019-dlct
description: Paper reproduction playbook for Bar-On, Dunkelman, Keller & Weizman (EUROCRYPT 2019, baron2019dlct) Differential-Linear Connectivity Table (DLCT) across AES and 4 lightweight S-boxes.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DLCT, differential-linear, S-box, AES, PRESENT, baron2019dlct]
---

# 论文复现指南：差分-线性连接表 DLCT（EUROCRYPT 2019）

## 1. 论文信息与边界声明
- **论文**：Achiya Bar-On, Orr Dunkelman, Nathan Keller, Ariel Weizman, *"DLCT: A New Tool for Differential-Linear Cryptanalysis"*（EUROCRYPT 2019，`eprint-2019-256`，库内 slug `baron2019dlct`）。
- **复现范围**：利用 FWHT 与精确枚举分别计算 AES 8-bit S 盒以及 PRESENT、GIFT、RECTANGLE、SKINNY-4 四个轻量级 4-bit S 盒的完整 DLCT，并核验边界不变量与最大非平凡偏差。
- **严格边界**：聚焦单轮 S 盒层 DLCT 精确评估；多轮中间连接需结合 DATF 或多轮 TDT 框架（不可用单轮 DLCT 替代多层连接）。

## 2. 论文核心思想
1. **消除差分-线性中间层的独立性误差**：受 BCT 启发，DLCT 专门刻画差分-线性三明治 $E = E_1 \circ E_m \circ E_0$ 中单层 S 盒 $E_m$ 的真实关联。
2. **精确定义**：对 $n$-bit S 盒 $S$、输入差分 $\Delta_i$ 与输出掩码 $\lambda_o$：
   $$\mathrm{DLCT}(\Delta_i, \lambda_o) = \bigl|\{ x \in \mathbb{F}_2^n \mid \langle \lambda_o, S(x) \oplus S(x \oplus \Delta_i) \rangle = 0 \}\bigr| - 2^{n-1}$$
   其归一化偏差为 $\mathrm{DLCT}(\Delta_i, \lambda_o) / 2^n$，相关性为 $\mathrm{DLCT}(\Delta_i, \lambda_o) / 2^{n-1}$。
3. **高效计算**：对每个固定 $\Delta_i$，对函数 $f_{\Delta_i}(x) = S(x) \oplus S(x \oplus \Delta_i)$ 做快速 Walsh–Hadamard 变换（FWHT）即可在 $O(n \cdot 2^{2n})$ 时间内算出整张 8-bit DLCT。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch8.py::repro_baron2019_dlct`
- **实测结果**：
  - **AES 8-bit S 盒**（FWHT 0.044s）：所有 $255 \times 255 = 65,025$ 非平凡对中 `max|DLCT| = 32`（归一化偏差 $2^{-3}$），直方图 `{8: 21420, 16: 18870, 24: 13260, 32: 3315}`，与 LAT 最大值 `32` 同阶；
  - **4 个轻量级 4-bit S 盒**（PRESENT、GIFT、RECTANGLE、SKINNY-4）：全部通过边界恒等 `DLCT[0][m] == DLCT[di][0] == 2^(n-1)` 检验（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **区分偏差（bias）与相关性（correlation）的 2 倍系数**：$\mathrm{corr} = 2 \cdot \mathrm{bias} = \mathrm{DLCT} / 2^{n-1}$，跨论文对比时务必统一口径。
- **DLCT 零项意味中间层精确抵消**：若 $\mathrm{DLCT}(\Delta_i, \lambda_o) = 0$，即便 $\Delta_i$ 差分概率高、$\lambda_o$ 线性相关性高，拼接后的真实差分-线性相关性仍为 0。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper baron2019dlct
```
- 实现：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/aes_differential_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_295_baron2019_dlct`｜命令：`symagent repro-paper baron2019dlct`
- **严格边界**：在 PRESENT、GIFT、SKINNY 4-bit S 盒上精确构造完整 DLCT 表并验证边界恒等式与非平凡极值；不含多轮完整密钥恢复。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `dlct_profiles`: `{"present": {"diag_ok": true, "max_abs_nontrivial": 8}, "gift": {"diag_ok": true, "max_abs_nontrivial": 8}, "skinny": {"diag_ok": true, "...`
  - `verified`: `True`
