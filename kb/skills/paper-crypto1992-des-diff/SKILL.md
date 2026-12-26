---
name: paper-crypto1992-des-diff
description: "Paper reproduction playbook for Eli Biham, Adi Shamir (1992, doi-10-1007-3-540-48071-4-34) - Differential Cryptanalysis of the Full 16-round DES"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DES, 1.1-A, doi-10-1007-3-540-48071-4-34]
---

# 论文复现指南：Differential Cryptanalysis of the Full 16-round DES（1992）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Adi Shamir, *"Differential Cryptanalysis of the Full 16-round DES"*（DOI 10.1007/3-540-48071-4_34，1992，库内 slug `doi-10-1007-3-540-48071-4-34`，链接 `https://doi.org/10.1007/3-540-48071-4_34`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`des`。
- **严格边界**：核验 DES 双向加解密与经典 2 轮迭代差分特征（概率 1/234）参考基线；非 2^47 选择明文完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-3-540-48071-4-34`，实测耗时 `0.0s`）：
  - `des_roundtrip_ok`: `True`
  - `des_ct_hex`: `56cc09e7cfdc4cef`
  - `classic_2r_iterative_prob_inv`: `234`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-3-540-48071-4-34
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
