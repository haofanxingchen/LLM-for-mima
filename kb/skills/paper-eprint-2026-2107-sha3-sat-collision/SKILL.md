---
name: paper-eprint-2026-2107-sha3-sat-collision
description: "Paper reproduction playbook for Yi Tu, Ling Song, Huaijin Wu, Jian Guo, Jian Weng, Chaoping Xing (2026, eprint-2026-2107) - Enhancing SAT Solving to Find (Near) Collisions in 6-Round SHA-3 Variants"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, 1.2-I, eprint-2026-2107]
---

# 论文复现指南：Enhancing SAT Solving to Find (Near) Collisions in 6-Round SHA-3 Variants（2026）

## 1. 论文信息与边界声明
- **论文**：Yi Tu, Ling Song, Huaijin Wu, Jian Guo, Jian Weng, Chaoping Xing, *"Enhancing SAT Solving to Find (Near) Collisions in 6-Round SHA-3 Variants"*（ePrint 2026/2107，2026，库内 slug `eprint-2026-2107`，链接 `https://eprint.iacr.org/2026/2107`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`sha3`。
- **严格边界**：精确验证 Keccak chi 层正向代数次数为 2、逆向 chi^-1 代数次数为 3 的非对称代数性质；非 6 轮完整 SAT 碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：改进 6 轮 SHA-3 碰撞的 SAT 建模：参数化 colliding-trail SAT、权重约束、 DDT=2 惩罚与 bit-granular greedy connector；给出 6 轮 SHAKE128 首个经典实用碰撞（d=160，约 2^47.82），以及 SHA3-224/256 的 6 轮近碰撞。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-2107`，实测耗时 `0.023s`）：
  - `chi_fwd_degree`: `2`
  - `chi_inv_degree`: `3`
  - `inverse_higher_degree`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-2107
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
