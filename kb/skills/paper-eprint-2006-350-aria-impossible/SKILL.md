---
name: paper-eprint-2006-350-aria-impossible
description: "Paper reproduction playbook for Wenling Wu, Wentao Zhang, Dengguo Feng (2006, eprint-2006-350-aria-impossible) - Impossible Differential Cryptanalysis of Reduced-Round ARIA and Camellia"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARIA, CAMELLIA, 1.1-D, eprint-2006-350-aria-impossible]
---

# 论文复现指南：Impossible Differential Cryptanalysis of Reduced-Round ARIA and Camellia（2006）

## 1. 论文信息与边界声明
- **论文**：Wenling Wu, Wentao Zhang, Dengguo Feng, *"Impossible Differential Cryptanalysis of Reduced-Round ARIA and Camellia"*（ICISC 2006 / ePrint 2006/350，2006，库内 slug `eprint-2006-350-aria-impossible`，链接 `https://eprint.iacr.org/2006/350`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`aria`, `camellia`。
- **严格边界**：验证 ARIA 扩散矩阵分支数 BN=8 严格阻断单字节到单字节转移（构成 4 轮不可能差分矛盾核心）；非 6 轮完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：Constructs 4-round impossible differentials for the involutional SPN block cipher ARIA using its branch-number-8 binary diffusion matrix and mounts a 6-round key-recovery attack on ARIA-128.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2006-350-aria-impossible`，实测耗时 `0.063s`）：
  - `aria_branch_number`: `8`
  - `impossible_1_to_1_transition_blocked`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2006-350-aria-impossible
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
