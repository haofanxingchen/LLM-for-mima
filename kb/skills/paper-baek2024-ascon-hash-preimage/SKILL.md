---
name: paper-baek2024-ascon-hash-preimage
description: "Paper reproduction playbook for Seungjun Baek, Giyoon Kim, Jongsung Kim (2024, baek2024ascon) - Algebraic and Guess-and-Determine Preimage Analysis on Reduced Ascon-Hash256"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ASCON, 1.2-J, baek2024ascon]
---

# 论文复现指南：Algebraic and Guess-and-Determine Preimage Analysis on Reduced Ascon-Hash256（2024）

## 1. 论文信息与边界声明
- **论文**：Seungjun Baek, Giyoon Kim, Jongsung Kim, *"Algebraic and Guess-and-Determine Preimage Analysis on Reduced Ascon-Hash256"*（ePrint 2024/371，2024，库内 slug `baek2024ascon`，链接 `https://eprint.iacr.org/2024/371`）。
- **分类与目标原语**：`1.2-J`（杂凑原像与海绵结构分析）｜涉及原语：`ascon`。
- **严格边界**：核验 Ascon-Hash 官方参考实现输出与 2 轮差分特征边界；非降轮 Ascon-Hash256 完整原像求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：分析海绵/置换非线性层的正向与逆向代数次数非对称性及降轮特征边界。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper baek2024ascon`，实测耗时 `0.0s`）：
  - `ascon_hash_empty_hex`: `7346bc14f036e87ae03d0997913088f5f68411434b3cf8b54fa796a80d251f91`
  - `ascon_hash_len`: `32`
  - `trail_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper baek2024ascon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
