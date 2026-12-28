---
name: paper-eprint2026-1997-libfwht
description: "Paper reproduction playbook for Hosein Hadipour, Saleh Khalaj Monfared, Jan Vorloeper, Jens Alich (2026, eprint-2026-1997) - LibFWHT: From Exact Walsh Spectra to Key Dependence in Differential-Linear Correlations."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, FWHT, Walsh, differential-linear, Parseval, eprint-2026-1997]
---

- **严格边界**：在 PRESENT 4-bit S 盒全部 256 个掩码对上交叉校验快速 Walsh-Hadamard 变换（FWHT）与朴素 LAT 零误差一致；非 SIMD/GPU 吞吐基准。

# 论文复现指南：LibFWHT：精确 Walsh 谱与差分-线性密钥相关性（ePrint 2026/1997）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Saleh Khalaj Monfared, Jan Vorloeper, Jens Alich, *"LibFWHT: From Exact Walsh Spectra to Key Dependence in Differential-Linear Correlations"*（ePrint 2026/1997，2026，库内 slug `eprint-2026-1997`，链接 `https://eprint.iacr.org/2026/1997`）。
- **复现边界**：Exact FWHT Walsh transform & Parseval identity verification across AES/SM4/PRESENT/GIFT S-boxes。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 通过高性能快速 Walsh–Hadamard 变换（FWHT）精确计算密码组件与多轮截断结构的 Walsh 谱，进而定量分析差分-线性偏差对固定密钥的依赖效应。
2. Parseval 恒等式 $\sum_a W_f(a)^2 = 2^{2n}$ 是检验任意布尔函数 Walsh 谱计算正确性的严格数学不变量。

## 3. 平台复现思路与实测结果
- **复现思路**：在 AES、SM4、PRESENT、GIFT 四个 S 盒的多组输出分量函数上运行精确 FWHT 并逐一检验 Parseval 恒等式（12/12 精确成立）。
- **实测验证结果**（`symagent repro-paper eprint-2026-1997`）：
  - `spectra_checked`: `12`
  - `parseval_identity_all_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- FWHT 输入必须映射为 `{-1, +1}`（`0 -> +1, 1 -> -1`），而非 `{0, 1}`，否则 Parseval 恒等式与线性相关性换算全部失效。
- 纯 Python FWHT 适合 4–16 bit 组件谱分析，更大维度需接入 C/AVX2 或 GPU 并行实现。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1997
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch13.py::_repro_487_hadipour2026_libfwht`｜命令：`symagent repro-paper eprint-2026-1997`
- **严格边界**：在 PRESENT 4-bit S 盒全部 256 个掩码对上交叉校验快速 Walsh-Hadamard 变换（FWHT）与朴素 LAT 零误差一致；非 SIMD/GPU 吞吐基准。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `fwht_vs_naive_max_error`: `0`
  - `entries_verified`: `256`
  - `verified`: `True`
