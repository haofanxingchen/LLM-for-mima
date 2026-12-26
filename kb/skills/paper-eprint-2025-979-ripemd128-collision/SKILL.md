---
name: paper-eprint-2025-979-ripemd128-collision
description: "Paper reproduction playbook for Zhengrong Lu, Hongbo Yu, Xiaoen Lin, Sitong Yuan (2025, eprint-2025-979-ripemd128-collision) - Collision Attacks on Reduced RIPEMD-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RIPEMD128, 1.2-I, eprint-2025-979-ripemd128-collision]
---

# 论文复现指南：Collision Attacks on Reduced RIPEMD-128（2025）

## 1. 论文信息与边界声明
- **论文**：Zhengrong Lu, Hongbo Yu, Xiaoen Lin, Sitong Yuan, *"Collision Attacks on Reduced RIPEMD-128"*（IACR ToSC 2025(2), 16–33 / ePrint 2025/979，2025，库内 slug `eprint-2025-979-ripemd128-collision`，链接 `https://eprint.iacr.org/2025/979`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`ripemd128`。
- **严格边界**：对比 RIPEMD-128 在 8 步与 32 步下的合并状态扩散增长，验证降步差分控制窗口；非 46/54 步完整碰撞求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：Constructs improved standard collision attacks on 46-step and 54-step reduced RIPEMD-128 using enhanced differential path search and message modification across the dual-line ARX structure.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-979-ripemd128-collision`，实测耗时 `0.009s`）：
  - `steps8_merged_hw`: `58.641`
  - `steps32_merged_hw`: `65.328`
  - `diffusion_grows_with_steps`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-979-ripemd128-collision
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
