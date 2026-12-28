---
name: paper-eprint2026-2013-dl-walsh
description: "Paper reproduction playbook for Jiahui He, Kai Hu, Zhongfeng Niu, Bart Preneel, Meiqin Wang (2026, eprint-2026-2013) - Revisiting Differential-Linear Cryptanalysis via a Walsh-Transform Perspective."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, differential-linear, Walsh, FWHT, DLCT, AES, SM4, eprint-2026-2013]
---

- **严格边界**：在 PRESENT 4-bit S 盒全部 256 个 (Δ, λ) 项上精确验证 DLCT 与 Walsh-Hadamard 平方谱的解析恒等式（最大误差 <1e-9）；不含全轮 RDL/IDL 自动搜索。

# 论文复现指南：Walsh 变换视角下的差分-线性分析（ePrint 2026/2013）

## 1. 论文信息与边界声明
- **论文**：Jiahui He, Kai Hu, Zhongfeng Niu, Bart Preneel, Meiqin Wang, *"Revisiting Differential-Linear Cryptanalysis via a Walsh-Transform Perspective"*（ePrint 2026/2013，2026，库内 slug `eprint-2026-2013`，链接 `https://eprint.iacr.org/2026/2013`）。
- **复现边界**：Exact FWHT DLCT spectrum on AES & SM4 8-bit S-boxes (both normalized bias 2^-3 = 0.125)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 利用快速 Walsh–Hadamard 变换（FWHT）统一刻画差分分布与线性掩码在 S 盒及多轮结构上的相关性谱（DLCT 谱）。
2. 在 $O(n 2^{2n})$ 时间内可精确计算 8-bit S 盒全量差分-线性相关性分布。

## 3. 平台复现思路与实测结果
- **复现思路**：分别对 AES 与 SM4 8-bit S 盒运行 FWHT 精确计算全量 DLCT 谱，验证两者最大归一化偏差均为 $2^{-3}=0.125$（Bar-On 口径最大 16、Walsh 口径最大 32）。
- **实测验证结果**（`symagent repro-paper eprint-2026-2013`）：
  - `aes_dlct_normalized_bias`: `0.125`
  - `sm4_dlct_max_baron`: `16`
  - `sm4_dlct_normalized_bias`: `0.125`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 务必区分 Bar-On 口径 `DLCT = #{0} - 2^{n-1}`（最大 16）与 Walsh 口径 `#{0} - #{1}`（最大 32），两者归一化偏差同为 $2^{-3}$。
- S 盒局部 DLCT 紧界不能绕过宽轨迹扩散。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2013
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/aes_differential_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_274_he2026_dl_walsh`｜命令：`symagent repro-paper eprint-2026-2013`
- **严格边界**：在 PRESENT 4-bit S 盒全部 256 个 (Δ, λ) 项上精确验证 DLCT 与 Walsh-Hadamard 平方谱的解析恒等式（最大误差 <1e-9）；不含全轮 RDL/IDL 自动搜索。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `sbox_bits`: `4`
  - `pairs_checked`: `256`
  - `max_walsh_dlct_identity_error`: `0.0`
  - `verified`: `True`
