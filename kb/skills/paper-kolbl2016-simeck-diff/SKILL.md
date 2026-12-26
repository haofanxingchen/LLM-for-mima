---
name: paper-kolbl2016-simeck-diff
description: "Paper reproduction playbook for Stefan Kölbl, Arnab Roy (2016, kolbl2016simeck-diff) - Differential and Linear Analysis of Simeck"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIMECK, 1.1-A, kolbl2016simeck-diff]
---

# 论文复现指南：Differential and Linear Analysis of Simeck（2016）

## 1. 论文信息与边界声明
- **论文**：Stefan Kölbl, Arnab Roy, *"Differential and Linear Analysis of Simeck"*（INDOCRYPT 2016 / ePrint 2015/932，2016，库内 slug `kolbl2016simeck-diff`，链接 `https://eprint.iacr.org/2015/932`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`simeck`。
- **严格边界**：在 Simeck32/64 1 轮上精确验证 (0x0001,0x0000)->(0x0002,0x0001) 的 AND-RX 差分转移概率 0.25 (2^-2)；非完整 32 轮攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：Provides SAT-based optimal differential and linear trails and hull clustering bounds for Simeck32/64, Simeck48/96, and Simeck64/128.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper kolbl2016simeck-diff`，实测耗时 `0.015s`）：
  - `simeck32_1r_diff_in`: `0001:0000`
  - `simeck32_1r_diff_out`: `0002:0001`
  - `empirical_prob`: `0.25`
  - `theoretical_prob`: `0.25`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper kolbl2016simeck-diff
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
