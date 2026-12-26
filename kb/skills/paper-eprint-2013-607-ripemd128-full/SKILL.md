---
name: paper-eprint-2013-607-ripemd128-full
description: "Paper reproduction playbook for Franck Landelle, Thomas Peyrin (2016, eprint-2013-607-ripemd128-full) - Cryptanalysis of Full RIPEMD-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RIPEMD128, 1.2-I, eprint-2013-607-ripemd128-full]
---

# 论文复现指南：Cryptanalysis of Full RIPEMD-128（2016）

## 1. 论文信息与边界声明
- **论文**：Franck Landelle, Thomas Peyrin, *"Cryptanalysis of Full RIPEMD-128"*（Journal of Cryptology 29 (2016) / ePrint 2013/607，2016，库内 slug `eprint-2013-607-ripemd128-full`，链接 `https://eprint.iacr.org/2013/607`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`ripemd128`。
- **严格边界**：实测 RIPEMD-128 左右双线在 16 步处的差分扩散不对称性；严格区分半自由起始碰撞与标准 IV 完整碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：Presents a semi-free-start collision attack on the full 64-step RIPEMD-128 compression function (complexity 2^35.7) and a distinguisher on the full RIPEMD-128 hash function.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2013-607-ripemd128-full`，实测耗时 `0.003s`）：
  - `iso10118_kat_ok`: `True`
  - `left_branch_mean_hw`: `64.859`
  - `right_branch_mean_hw`: `56.406`
  - `merged_avalanche_ratio`: `0.50903`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2013-607-ripemd128-full
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
