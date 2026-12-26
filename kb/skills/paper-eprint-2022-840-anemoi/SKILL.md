---
name: paper-eprint-2022-840-anemoi
description: "Paper reproduction playbook for Clémence Bouvier, Pierre Briaud, Pyrros Chaidos, Léo Perrin, Robin Salen, Vesselin Velichkov, Danny Willems (2023, eprint-2022-840-anemoi) - New Design Techniques for Efficient Arithmetization-Oriented Hash Functions: Anemoi Permutations and Jive Compression Mode"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ANEMOI, 1.3-H, eprint-2022-840-anemoi]
---

# 论文复现指南：New Design Techniques for Efficient Arithmetization-Oriented Hash Functions: Anemoi Permutations and Jive Compression Mode（2023）

## 1. 论文信息与边界声明
- **论文**：Clémence Bouvier, Pierre Briaud, Pyrros Chaidos, Léo Perrin, Robin Salen, Vesselin Velichkov, Danny Willems, *"New Design Techniques for Efficient Arithmetization-Oriented Hash Functions: Anemoi Permutations and Jive Compression Mode"*（CRYPTO 2023 / ePrint 2022/840，2023，库内 slug `eprint-2022-840-anemoi`，链接 `https://eprint.iacr.org/2022/840`）。
- **分类与目标原语**：`1.3-H`｜涉及原语：`anemoi`。
- **严格边界**：在 Goldilocks 素域上精确验证 Anemoi Open Flystel 正逆双射与 4 轮全元素扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出面向零知识证明的 Anemoi 置换族与 Jive 压缩模式，引入 Flystel 蝶形 S 盒结构， 在 R1CS 与 Plonk 算术化后端下同时实现极低电路约束开销与清晰代数安全边界。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2022-840-anemoi`，实测耗时 `0.005s`）：
  - `bijection_ok`: `True`
  - `full_4elem_diffusion`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2022-840-anemoi
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
