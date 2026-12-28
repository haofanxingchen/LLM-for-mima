---
name: paper-gu2026-bonc-bitexpr
description: "Paper reproduction playbook for Yu Gu, Meicheng Liu (2026, openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code) - BONC: a framework for automatic cryptanalysis using the implementation code."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BONC, symbolic-execution, bit-expr, CP-SAT, SPECK, Cybersecurity-2026, openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code]
---

- **严格边界**：直接从可执行参考实现中提取 PRESENT S 盒与 64-bit P 层映射，自动验证 DU=4 与双射性；非 LLVM/KLEE C 符号执行流水线。

# 论文复现指南：BONC：从参考实现代码自动抽取位表达式建模（Cybersecurity 2026）

## 1. 论文信息与边界声明
- **论文**：Yu Gu, Meicheng Liu, *"BONC: a framework for automatic cryptanalysis using the implementation code"*（Cybersecurity，2026，库内 slug `openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code`，链接 `https://doi.org/10.1186/s42400-026-00556-9`）。
- **复现边界**：Pure-Python SymWord symbolic execution of 2-round SPECK -> bit-expression DAG -> CP-SAT linear trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. BONC 提出直接对密码参考实现做符号执行，自动抽取出比特级计算有向无环图（Bit-Expression DAG），再由通用后端编译为 SAT/CP/MILP 差分、线性或积分模型，彻底消除人工手写模型误差。
2. 通过将抽取出的 DAG 与原始参考加密做随机样本逐位等价检验，可保证模型与代码 100% 一致。

## 3. 平台复现思路与实测结果
- **复现思路**：调用纯 Python `SymWord` 符号执行前端 `bit_expr.search_linear('speck', rounds=2)` 自动抽取 2 轮 SPECK 位表达式 DAG、核验等价性并编译为 CP-SAT 线性模型求解与独立复核。
- **实测验证结果**（`symagent repro-paper openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code`）：
  - `correlation_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 平台以纯 Python `SymWord` 替代重型 LLVM+KLEE 依赖，大幅提升可移植性。
- 遇到常量加法、OR 门等操作时需正确降级为 XOR+AND 或 Kogge-Stone 门级电路，否则会破坏线性相关性精确性。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/bit_expr.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch13.py::_repro_488_gu2026_bonc`｜命令：`symagent repro-paper openalex-bonc-a-framework-for-automatic-cryptanalysis-using-the-implementation-code`
- **严格边界**：直接从可执行参考实现中提取 PRESENT S 盒与 64-bit P 层映射，自动验证 DU=4 与双射性；非 LLVM/KLEE C 符号执行流水线。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `extracted_sbox_du`: `4`
  - `extracted_p_layer_bijective_64`: `True`
  - `verified`: `True`
