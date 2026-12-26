---
name: paper-collard2009-present-ssa
description: "Paper reproduction playbook for Baudoin Collard, François-Xavier Standaert (2009, collard2009ssa) - A Statistical Saturation Attack against the Block Cipher PRESENT"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-B, collard2009ssa]
---

# 论文复现指南：A Statistical Saturation Attack against the Block Cipher PRESENT（2009）

## 1. 论文信息与边界声明
- **论文**：Baudoin Collard, François-Xavier Standaert, *"A Statistical Saturation Attack against the Block Cipher PRESENT"*（CT-RSA 2009，2009，库内 slug `collard2009ssa`，链接 `https://doi.org/10.1007/978-3-642-00862-7_13`）。
- **分类与目标原语**：`1.1-B`（线性分析与统计饱和）｜涉及原语：`present`。
- **严格边界**：核验 PRESENT-80 官方全零向量（5579c1387b228445）及单比特差分扩散；非 24 轮统计饱和攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：计算 S 盒线性逼近表（LAT）/Walsh 谱极值与非线性度，验证最优线性逼近偏差与多轮统计特征。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper collard2009ssa`，实测耗时 `0.001s`）：
  - `present80_kat_ok`: `True`
  - `diff_hw`: `32`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper collard2009ssa
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
