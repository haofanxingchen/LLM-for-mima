---
name: paper-okada2025-chacha-arx-linear
description: "Paper reproduction playbook for Yurie Okada, Atsuki Nagai, Atsuko Miyaji (2025, eprint-2025-2128) - Refined Linear Approximations for ARX Ciphers and Their Application to ChaCha."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARX, linear, ChaCha, bit-expr, eprint-2025-2128]
---

# 论文复现指南：ARX 改进线性逼近与 ChaCha 分析（ePrint 2025/2128）

## 1. 论文信息与边界声明
- **论文**：Yurie Okada, Atsuki Nagai, Atsuko Miyaji, *"Refined Linear Approximations for ARX Ciphers and Their Application to ChaCha"*（ePrint 2025/2128，2025，库内 slug `eprint-2025-2128`，链接 `https://eprint.iacr.org/2025/2128`）。
- **复现边界**：ChaCha20 single quarter-round bit-expression linear approximation search & independent verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对 ChaCha/Salsa20 等连续模加 ARX 结构，细化连续模加的线性逼近模型，消除独立性假设导致的系统偏差。
2. 通过比特级精确线性建模连接理论相关性与实验偏差。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 `bit_expr.search_linear('chacha20', rounds=1)` 对 ChaCha20 单次 quarter-round 参考实现做符号执行抽取 DAG 并编译为 CP-SAT 线性模型，完成独立相关性复核。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-2128`）：
  - `correlation_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 单 quarter-round 属于 component 级模型，不能直接外推为完整 20 轮 ChaCha20 密钥恢复。
- ARX 模加线性掩码必须从高位到低位（MSB→LSB）传播。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-2128
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/bit_expr.py`
