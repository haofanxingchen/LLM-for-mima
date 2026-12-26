---
name: paper-rivest1998-rc6
description: "Paper reproduction playbook for Ronald L. Rivest, M. J. B. Robshaw, R. Sidney, Y. L. Yin (1998, rivest1998rc6) - The RC6 Block Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RC6, 1.3-B, rivest1998rc6]
---

# 论文复现指南：The RC6 Block Cipher（1998）

## 1. 论文信息与边界声明
- **论文**：Ronald L. Rivest, M. J. B. Robshaw, R. Sidney, Y. L. Yin, *"The RC6 Block Cipher"*（First AES Candidate Conference 1998，1998，库内 slug `rivest1998rc6`，链接 `https://people.csail.mit.edu/rivest/pubs/RRSY98.pdf`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`rc6`。
- **严格边界**：核验 AES 决赛算法 RC6-32/20/16 官方测试向量并实测 4 轮二次乘法数据相关移位扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Specification of the AES finalist RC6-32/20/b adding quadratic multiplication and 4-word parallelism to RC5.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rivest1998rc6`，实测耗时 `0.001s`）：
  - `aes_finalist_kat_ok`: `True`
  - `rc6_4r_avalanche`: `0.50195`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rivest1998rc6
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
