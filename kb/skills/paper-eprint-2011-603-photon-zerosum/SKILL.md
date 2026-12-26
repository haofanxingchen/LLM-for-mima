---
name: paper-eprint-2011-603-photon-zerosum
description: "Paper reproduction playbook for Le Dong, Wenling Wu, Shuang Wu, Jian Zou (2011, eprint-2011-603) - Advanced Zero-Sum Distinguishers for the Permutations of the PHOTON Family"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PHOTON, 1.2-I, eprint-2011-603]
---

# 论文复现指南：Advanced Zero-Sum Distinguishers for the Permutations of the PHOTON Family（2011）

## 1. 论文信息与边界声明
- **论文**：Le Dong, Wenling Wu, Shuang Wu, Jian Zou, *"Advanced Zero-Sum Distinguishers for the Permutations of the PHOTON Family"*（ePrint 2011/603，2011，库内 slug `eprint-2011-603`，链接 `https://eprint.iacr.org/2011/603`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`photon`。
- **严格边界**：核验 PHOTON-128/16/16 摘要长度与 PRESENT 4-bit S 盒代数次数 3（零和区分器次数界基元）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We estimate upper bounds on the algebraic degrees of round-reduced PHOTON permutations and construct zero-sum distinguishers. Using integral properties and the super-sbox technique we extend one or two rounds in the middle. Based on new degree bounds, full-round zero-sum distinguishers for the first four permutations can be constructed; the results do not threaten the security of the hash family.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2011-603`，实测耗时 `0.02s`）：
  - `photon_digest_len`: `16`
  - `present_sbox_deg`: `3`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2011-603
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
