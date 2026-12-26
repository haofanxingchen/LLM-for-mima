---
name: paper-eprint-2024-347-freelunch
description: "Paper reproduction playbook for Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum (2024, eprint-2024-347-freelunch) - The Algebraic FreeLunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ANEMOI, GRIFFIN, RESCUE-PRIME, 1.1-H, eprint-2024-347-freelunch]
---

# 论文复现指南：The Algebraic FreeLunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives（2024）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum, *"The Algebraic FreeLunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives"*（CRYPTO 2024 / ePrint 2024/347，2024，库内 slug `eprint-2024-347-freelunch`，链接 `https://eprint.iacr.org/2024/347`）。
- **分类与目标原语**：`1.1-H`｜涉及原语：`anemoi`, `griffin`, `rescue-prime`。
- **严格边界**：在 2 轮 Anemoi、Griffin、Rescue-Prime 素域置换上联合核验可逆代数结构；非完整轮 Gröbner 基求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出 FreeLunch 代数攻击框架，针对 Griffin、Anemoi 与 ArionHash 等算术化友好置换的 CICO 问题， 通过精心设计单项式序使自然多项式系统直接成为零计算成本的 Gröbner 基，显著降低代数求解复杂度。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2024-347-freelunch`，实测耗时 `0.006s`）：
  - `anemoi_ok`: `True`
  - `griffin_ok`: `True`
  - `rescue_prime_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-347-freelunch
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
