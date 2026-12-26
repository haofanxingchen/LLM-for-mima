---
name: paper-eprint-2014-945-sha512-boom
description: "Paper reproduction playbook for Hongbo Yu, Dongxia Bai (2014, eprint-2014-945) - Boomerang Attack on Step-Reduced SHA-512"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA512, 1.2-I, eprint-2014-945]
---

# 论文复现指南：Boomerang Attack on Step-Reduced SHA-512（2014）

## 1. 论文信息与边界声明
- **论文**：Hongbo Yu, Dongxia Bai, *"Boomerang Attack on Step-Reduced SHA-512"*（ePrint 2014/945，2014，库内 slug `eprint-2014-945`，链接 `https://eprint.iacr.org/2014/945`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`sha512`。
- **严格边界**：核验 FIPS 180-4 SHA-512 官方向量与 64-bit 模加 MSB 抵消精确概率 1.0；非降步完整回旋镖攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We analyze SHA-512 with respect to boomerang attack. A boomerang distinguisher on the SHA-512 compression function reduced to 48 steps is proposed, with practical complexity 2^51. A practical example of the 48-step distinguisher is also given.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2014-945`，实测耗时 `0.0s`）：
  - `sha512_fips180_ok`: `True`
  - `msb64_add_prob`: `1.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2014-945
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
