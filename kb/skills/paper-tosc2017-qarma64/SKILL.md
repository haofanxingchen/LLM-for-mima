---
name: paper-tosc2017-qarma64
description: "Paper reproduction playbook for Roberto Avanzi (2017, tosc2017-avanzi-qarma) - The QARMA Block Cipher Family: Almost MDS Matrices Over Rings With Zero Divisors, Nearly Symmetric Even-Mansour Constructions With Non-Involutory Central Rounds, and Search Heuristics for Low-Latency S-Boxes"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, QARMA64, 1.3-B, tosc2017-avanzi-qarma]
---

# 论文复现指南：The QARMA Block Cipher Family: Almost MDS Matrices Over Rings With Zero Divisors, Nearly Symmetric Even-Mansour Constructions With Non-Involutory Central Rounds, and Search Heuristics for Low-Latency S-Boxes（2017）

## 1. 论文信息与边界声明
- **论文**：Roberto Avanzi, *"The QARMA Block Cipher Family: Almost MDS Matrices Over Rings With Zero Divisors, Nearly Symmetric Even-Mansour Constructions With Non-Involutory Central Rounds, and Search Heuristics for Low-Latency S-Boxes"*（IACR ToSC 2017(1), pp. 4–44，2017，库内 slug `tosc2017-avanzi-qarma`，链接 `https://doi.org/10.13154/tosc.v2017.i1.4-44`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`qarma64`。
- **严格边界**：核验 QARMA-64-5 反射调柄分组密码官方向量与组件审计。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：提出面向硬件指针认证（ARMv8.3 PAC）与内存加密的超低延迟反射式可调分组密码族 QARMA-64/128， 结合近似 MDS 对合矩阵 M_{4,2}、中心伪反射器与低延迟 4-bit 对合 S 盒 sigma_0。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper tosc2017-avanzi-qarma`，实测耗时 `0.023s`）：
  - `qarma64_audit_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper tosc2017-avanzi-qarma
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
