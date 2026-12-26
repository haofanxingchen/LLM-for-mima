---
name: paper-daemen2000-noekeon
description: "Paper reproduction playbook for Joan Daemen, Michaël Peeters, Gilles Van Assche, Vincent Rijmen (2000, daemen2000noekeon) - NESSIE Proposal: NOEKEON"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, NOEKEON, 1.3-B, daemen2000noekeon]
---

# 论文复现指南：NESSIE Proposal: NOEKEON（2000）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Michaël Peeters, Gilles Van Assche, Vincent Rijmen, *"NESSIE Proposal: NOEKEON"*（NESSIE First Workshop 2000，2000，库内 slug `daemen2000noekeon`，链接 `https://gro.noekeon.org/`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`noekeon`。
- **严格边界**：核验 NESSIE 官方 NOEKEON 测试向量，并穷举提取 Gamma 4-bit 对合 S 盒（DU=4, NL=4, 对合性=True）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：Design specification of the 128-bit involutional bit-sliced block cipher NOEKEON in both Direct and Indirect keying modes.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper daemen2000noekeon`，实测耗时 `0.005s`）：
  - `nessie_kat_ok`: `True`
  - `gamma_involution`: `True`
  - `gamma_du`: `4`
  - `gamma_nl`: `4.0`
  - `avalanche_4r`: `0.49524`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper daemen2000noekeon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
