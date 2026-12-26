---
name: paper-crypto1994-des-linear
description: "Paper reproduction playbook for Mitsuru Matsui (1994, doi-10-1007-3-540-48658-5-1) - The First Experimental Cryptanalysis of the Data Encryption Standard"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DES, 1.1-B, doi-10-1007-3-540-48658-5-1]
---

# 论文复现指南：The First Experimental Cryptanalysis of the Data Encryption Standard（1994）

## 1. 论文信息与边界声明
- **论文**：Mitsuru Matsui, *"The First Experimental Cryptanalysis of the Data Encryption Standard"*（DOI 10.1007/3-540-48658-5_1，1994，库内 slug `doi-10-1007-3-540-48658-5-1`，链接 `https://doi.org/10.1007/3-540-48658-5_1`）。
- **分类与目标原语**：`1.1-B`（线性分析与统计饱和）｜涉及原语：`des`。
- **严格边界**：穷举 64 个输入精确复现 Matsui 著名的 DES S5 最优线性逼近（输入掩码 0x10、输出掩码 0x0F，精确偏差 |12/64-1/2|=20/64=0.3125）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：计算 S 盒线性逼近表（LAT）/Walsh 谱极值与非线性度，验证最优线性逼近偏差与多轮统计特征。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-3-540-48658-5-1`，实测耗时 `0.0s`）：
  - `des_s5_matches`: `12`
  - `des_s5_abs_bias`: `0.3125`
  - `matsui_exact_20_over_64`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-3-540-48658-5-1
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
