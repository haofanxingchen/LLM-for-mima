---
name: paper-eprint-2014-831-tweakey-deoxys
description: "Paper reproduction playbook for Jérémy Jean, Ivica Nikolić, Thomas Peyrin (2014, eprint-2014-831-tweakey-deoxys) - Tweaks and Keys for Block Ciphers: the TWEAKEY Framework"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DEOXYS-BC, 1.3-B, eprint-2014-831-tweakey-deoxys]
---

# 论文复现指南：Tweaks and Keys for Block Ciphers: the TWEAKEY Framework（2014）

## 1. 论文信息与边界声明
- **论文**：Jérémy Jean, Ivica Nikolić, Thomas Peyrin, *"Tweaks and Keys for Block Ciphers: the TWEAKEY Framework"*（ASIACRYPT 2014 / ePrint 2014/831，2014，库内 slug `eprint-2014-831-tweakey-deoxys`，链接 `https://eprint.iacr.org/2014/831`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`deoxys-bc`。
- **严格边界**：在 4 轮 Deoxys-BC-256 上验证 TWEAKEY 框架下 RTK2 活跃 S 盒抵消特性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出统一调柄与密钥编排的 TWEAKEY 设计框架（STK 构造与多轮抵消界定理），并衍生出 CAESAR 竞赛胜出族 Deoxys-BC 及轻量级 SKINNY 的可调密钥编排体系。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2014-831-tweakey-deoxys`，实测耗时 `1.236s`）：
  - `deoxys_rtk2_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2014-831-tweakey-deoxys
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
