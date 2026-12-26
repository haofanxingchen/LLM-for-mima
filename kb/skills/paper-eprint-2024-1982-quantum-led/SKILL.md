---
name: paper-eprint-2024-1982-quantum-led
description: "Paper reproduction playbook for Siyi Wang, Kyungbae Jang, Anubhab Baksi, Sumanta Chakraborty, Bryan Lee, Anupam Chattopadhyay, Hwajeong Seo (2024, eprint-2024-1982) - New Results in Quantum Analysis of LED: Featuring One and Two Oracle Attacks"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, LED, 1.1-K, eprint-2024-1982]
---

# 论文复现指南：New Results in Quantum Analysis of LED: Featuring One and Two Oracle Attacks（2024）

## 1. 论文信息与边界声明
- **论文**：Siyi Wang, Kyungbae Jang, Anubhab Baksi, Sumanta Chakraborty, Bryan Lee, Anupam Chattopadhyay, Hwajeong Seo, *"New Results in Quantum Analysis of LED: Featuring One and Two Oracle Attacks"*（ePrint 2024/1982，2024，库内 slug `eprint-2024-1982`，链接 `https://eprint.iacr.org/2024/1982`）。
- **分类与目标原语**：`1.1-K`｜涉及原语：`led`。
- **严格边界**：建立 LED-64 基于 PRESENT 4-bit S 盒的 Grover Oracle T 门资源估算模型；非量子电路硬件执行。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We present quantum analysis of the LED block cipher, including one- and two-oracle attacks.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2024-1982`，实测耗时 `0.0s`）：
  - `led64_t_per_oracle`: `16384`
  - `led64_grover_log2_t`: `45.65`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-1982
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
