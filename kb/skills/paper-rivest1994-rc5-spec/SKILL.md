---
name: paper-rivest1994-rc5-spec
description: "Paper reproduction playbook for Ronald L. Rivest (1994, rivest1994rc5) - The RC5 Encryption Algorithm"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RC5, 1.3-B, rivest1994rc5]
---

# 论文复现指南：The RC5 Encryption Algorithm（1994）

## 1. 论文信息与边界声明
- **论文**：Ronald L. Rivest, *"The RC5 Encryption Algorithm"*（FSE 1994 / IETF RFC 2040，1994，库内 slug `rivest1994rc5`，链接 `https://datatracker.ietf.org/doc/html/rfc2040`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`rc5`。
- **严格边界**：核验 RFC 2040 全部 3 组官方 RC5-32/12/16 标准测试向量与 26 字密钥扩展双向加解密一致性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：Introduces RC5-w/r/b, a parameterized symmetric block cipher relying heavily on data-dependent rotations as its primary source of nonlinearity.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rivest1994rc5`，实测耗时 `0.0s`）：
  - `rfc2040_vectors_passed`: `3`
  - `rfc2040_vectors_total`: `3`
  - `subkey_words_12r`: `26`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rivest1994rc5
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
