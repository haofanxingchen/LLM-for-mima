---
name: paper-biryukov1998-rc5-diff
description: "Paper reproduction playbook for Alex Biryukov, Eyal Kushilevitz (1998, biryukov1998rc5-diff) - Improved Differential Cryptanalysis of RC5"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RC5, 1.1-A, biryukov1998rc5-diff]
---

# 论文复现指南：Improved Differential Cryptanalysis of RC5（1998）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Eyal Kushilevitz, *"Improved Differential Cryptanalysis of RC5"*（EUROCRYPT 1998，1998，库内 slug `biryukov1998rc5-diff`，链接 `https://doi.org/10.1007/BFb0054119`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`rc5`。
- **严格边界**：在 1 轮 RC5-32 上验证低 5 位零旋转条件下的好对（good pair）MSB 差分概率为 1；非完整 12 轮攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：Improves differential cryptanalysis of RC5-32/12 using partial differentials and good pairs exploiting rotation invariance.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper biryukov1998rc5-diff`，实测耗时 `0.001s`）：
  - `rc5_1r_good_pair_msb_hits`: `256`
  - `samples`: `256`
  - `good_pair_rate`: `1.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper biryukov1998rc5-diff
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
