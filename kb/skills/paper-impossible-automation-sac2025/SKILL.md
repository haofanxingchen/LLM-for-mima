---
name: paper-impossible-automation-sac2025
description: Paper reproduction playbook for Bellini et al. (SAC 2025, bellini2025impossibleautomation) automated impossible differential search via ternary miss-in-the-middle and CP-SAT certification.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, impossible-differential, miss-in-the-middle, CP-SAT, SPN, bellini2025impossibleautomation]
---

# 论文复现指南：自动化不可能差分搜索与精确认证（SAC 2025）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini 等, *"Impossible Differentials Automation"*（SAC 2025，`bellini2025impossibleautomation`）。
- **目标对象**：SPN 分组密码的不可能差分（Impossible Differential）自动发现与精确认证（平台覆盖 PRESENT、GIFT、RECTANGLE、SKINNY、LED、MIDORI 共 6 个 SPN 算法）。
- **严格边界**：给出的是**截断/比特级不可能差分区分器证明**（UNSAT 认证），不包含外围密钥恢复轮的复杂度优化；区分器成立并不自动等价于全轮密钥恢复攻击。

## 2. 论文核心思想
1. **三值（Ternary）Miss-in-the-Middle 传播**：将每个比特/半字节的状态抽象为 `{0 (确定无差), 1 (确定有差), ? (未知)}` 三值域；从明文侧正向传播 `r1` 轮、从密文侧逆向传播 `r2` 轮，只要在中间相遇层出现某一位同时满足“正向必为 0 且逆向必为 1”（或反之），即产生矛盾，证明 `(Δ_in, Δ_out)` 经 `r1 + r2` 轮不可能到达。
2. **两阶段“快筛 + 精确认证”**：三值截断传播速度极快，适合大范围扫描候选端点；但会漏掉依赖具体 S 盒 DDT 零项的精确不可能差分。因此需要用精确求解器（SAT/CP-SAT）对候选端点或有界单 bit/nibble 端点空间做 UNSAT 认证。

## 3. 平台复现思路
- **核心模块**：`src/symagent/analysis/impossible.py`
  1. **通用 SPN 适配**：直接复用 `analysis/spn.py` 与 `spn_ciphers.py` 的 S 盒 DDT 与 GF(2) 线性层矩阵，并缓存 DDT/线性矩阵以显著加速 LED、MIDORI 等多分支线性层的传播。
  2. **`auto_search` 两级流水线**：
     - 第一级：ternary miss-in-the-middle 正/逆向模式传播快筛；
     - 第二级：若三值快筛未命中，则回退到有界精确 CP-SAT 单 bit/nibble 端点扫描；
  3. **二次独立认证**：任何候选不可能差分端点最终都提交给精确 DDT + 线性层 CP-SAT 模型判定 `INFEASIBLE (UNSAT)`，避免只信近似三值传播。

## 4. 复现关键要点与易错陷阱
- **UNSAT ≠ 超时（UNKNOWN）**：求解器返回 `UNKNOWN`（超时）绝不能当作不可能差分证明，必须严格要求状态为 `INFEASIBLE` 才记为 `verified=true`。
- **逆线性层一致性**：逆向传播依赖精确的 `L^{-1}` 矩阵，上线新 SPN 算法前必须先断言 `L^{-1}(L(x)) == x` 与参考实现逐位一致。
- **轮边界对齐**：确认最后一轮是否包含线性层（如 MIDORI 末轮 S-box-only 约定），否则可能证出伪不可能差分。

## 5. 复现命令与关联文件
```powershell
symagent impossible-check --cipher present --rounds 4 --auto
pytest tests/test_impossible.py
```
- 实现：`src/symagent/analysis/impossible.py`、`src/symagent/analysis/spn.py`
- 测试：`tests/test_impossible.py`
- 文档：`docs/platform-optimization-2026-12.md`
