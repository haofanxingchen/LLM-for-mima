---
name: paper-eprint-2016-197-quantum-period
description: "Paper reproduction playbook for Marc Kaplan, Gaëtan Leurent, Anthony Leverrier, María Naya-Plasencia (2016, eprint-2016-197-quantum-period-finding) - Breaking Symmetric Cryptosystems using Quantum Period Finding"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-K, eprint-2016-197-quantum-period-finding]
---

# 论文复现指南：Breaking Symmetric Cryptosystems using Quantum Period Finding（2016）

## 1. 论文信息与边界声明
- **论文**：Marc Kaplan, Gaëtan Leurent, Anthony Leverrier, María Naya-Plasencia, *"Breaking Symmetric Cryptosystems using Quantum Period Finding"*（CRYPTO 2016 / ePrint 2016/197，2016，库内 slug `eprint-2016-197-quantum-period-finding`，链接 `https://eprint.iacr.org/2016/197`）。
- **分类与目标原语**：`1.1-K`｜涉及原语：`present`。
- **严格边界**：在 6-bit 缩放 Even–Mansour 上精确复现 Simon 周期查找 100% 恢复隐藏密钥 k1；非真实量子硬件。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：将 Simon 量子周期查找算法系统化应用于对称密码工作模式与构造（CBC-MAC、PMAC、GMAC、OCB、LRW 等）， 证明在 Q2 叠加态查询模型下多项经典对称模式可在多项式量子查询内被攻破。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2016-197-quantum-period-finding`，实测耗时 `0.0s`）：
  - `true_k1`: `43`
  - `recovered_periods`: `[43]`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2016-197-quantum-period-finding
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
