---
name: paper-langford1994-diff-linear
description: Paper reproduction playbook for Langford & Hellman (CRYPTO 1994, langford1994differential-linear) Differential-Linear Cryptanalysis verified empirically on PRESENT-80.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, differential-linear, PRESENT, CRYPTO-1994, langford1994differential-linear]
---

# 论文复现指南：差分-线性密码分析（CRYPTO 1994）

## 1. 论文信息与边界声明
- **论文**：Susan K. Langford, Martin E. Hellman, *"Differential-Linear Cryptanalysis"*（CRYPTO 1994，DOI `10.1007/3-540-48658-5_3`，库内 slug `langford1994differential-linear`）。
- **复现范围**：在 1 轮 PRESENT-80 上构造差分-线性区分器（输入差分 `0000000000000001`、输出掩码 `0000000000000001`），跨 16 把随机密钥、8192 对选择明文实测密文差分掩码奇偶相关性。
- **严格边界**：验证差分-线性区分器的核心构造与统计相关性（reduced-round 区分器），不含多轮外围密钥恢复。

## 2. 论文核心思想
1. **差分与线性的拼接**：将加密函数拆为 $E = E_1 \circ E_0$。前半段 $E_0$ 使用高概率（或截断）差分 $\Delta_{\mathrm{in}} \to \Delta_{\mathrm{mid}}$，使得中间状态的某个掩码内积 $\langle \Gamma_{\mathrm{mid}}, \Delta_{\mathrm{mid}} \rangle$ 具有确定/偏置奇偶性；后半段 $E_1$ 使用线性逼近 $\Gamma_{\mathrm{mid}} \to \Gamma_{\mathrm{out}}$（相关性 $q$）。
2. **总相关性估计**：若 $E_0$ 保持输入差分到中间掩码的奇偶不变概率为 $p$，则整体密文对满足 $\langle \Gamma_{\mathrm{out}}, C \oplus C' \rangle = 0$ 的相关性约为 $p \cdot q^2$（经典 Langford–Hellman 公式），数据复杂度约为 $O(p^{-2} q^{-4})$。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch8.py::repro_langford1994_dl`
- **实测结果**：
  - 选取 PRESENT S 盒上最大相关性差分-线性对：`input_diff = 0000000000000001`、`output_mask = 0000000000000001`，理论绝对相关性 `1.0`；
  - 跨 16 把随机密钥、共 `8192` 对选择明文实测 `observed_abs_corr = 1.0`（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **中间层耦合会破坏 $p \cdot q^2$ 独立假设**：当 $E_0$ 与 $E_1$ 紧邻同一 S 盒层时，必须引入 DLCT（Bar-On et al. EUROCRYPT 2019）精确计算中间连接相关性，否则可能出现理论预测与实测大幅背离。
- **差分-线性区分器需要选择明文（CPA）**：与纯线性分析（KPA）不同，差分-线性因为前半段是差分，数据模型升级为 CPA。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper langford1994differential-linear
```
- 实现：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/differential_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_294_langford1994_dl`｜命令：`symagent repro-paper langford1994differential-linear`
- **严格边界**：利用联合 DLCT 模型搜索 3 轮 PRESENT 差分-线性区分器并在 1024 组 fresh-key 上实测验证显著相关性（z>4）；非 8 轮 DES 完整攻击。
- **实测耗时**：`1.501s`
- **实测指标**：
  - `present_3r_dl_in_diff`: `0x6000000000000000`
  - `present_3r_dl_out_mask`: `0x400000`
  - `empirical_dl_corr`: `0.4297`
  - `z_score`: `13.75`
  - `verified`: `True`
