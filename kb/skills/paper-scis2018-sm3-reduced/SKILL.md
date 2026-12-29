---
name: paper-scis2018-sm3-reduced
description: "Paper reproduction playbook for Yanzhao Shen, Dongxia Bai, Hongbo Yu (2018, doi-10-1007-s11432-016-9091-1) - Improved cryptanalysis of step-reduced SM3"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM3, 1.2-I, doi-10-1007-s11432-016-9091-1]
---

# 论文复现指南：Improved cryptanalysis of step-reduced SM3（2018）

## 1. 论文信息与边界声明
- **论文**：Yanzhao Shen, Dongxia Bai, Hongbo Yu, *"Improved cryptanalysis of step-reduced SM3"*（Science China Information Sciences，2018，库内 slug `doi-10-1007-s11432-016-9091-1`，链接 `https://doi.org/10.1007/s11432-016-9091-1`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`sm3`。
- **严格边界**：核验 SM3 GM/T 0004-2012 官方向量并追踪前 16 步压缩函数内部寄存器轨迹；非完整 64 步碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-s11432-016-9091-1`，实测耗时 `0.001s`）：
  - `sm3_gmt0004_abc_kat_ok`: `True`
  - `sm3_trace_steps`: `64`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-s11432-016-9091-1
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
