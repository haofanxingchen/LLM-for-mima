---
name: paper-bernstein2017-gimli
description: "Paper reproduction playbook for Daniel J. Bernstein, Stefan Kölbl, Stefan Lucks, Pedro Maat Costa Massolino, Florian Mendel, Kashif Nawaz, Tobias Schneider, Peter Schwabe, François-Xavier Standaert, Yosuke Todo, Benoît Viguier (2017, bernstein2017gimli) - Gimli: A Cross-Platform Permutation"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIMLI, 1.2-I, bernstein2017gimli]
---

# 论文复现指南：Gimli: A Cross-Platform Permutation（2017）

## 1. 论文信息与边界声明
- **论文**：Daniel J. Bernstein, Stefan Kölbl, Stefan Lucks, Pedro Maat Costa Massolino, Florian Mendel, Kashif Nawaz, Tobias Schneider, Peter Schwabe, François-Xavier Standaert, Yosuke Todo, Benoît Viguier, *"Gimli: A Cross-Platform Permutation"*（CHES 2017 / ePrint 2017/630，2017，库内 slug `bernstein2017gimli`，链接 `https://eprint.iacr.org/2017/630`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`gimli`。
- **严格边界**：核验 Gimli-Hash 官方空消息标准测试向量（b0634b2c...ac271f67）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：Gimli：384-bit 置换，24 轮 4×3 字 SP-box（非线性的 x⊕y⊕z 组合、旋转与进位交换）， 兼顾硬件面积与软件位切片速度，可作为哈希、AEAD 与 PRNG 的底层置换。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper bernstein2017gimli`，实测耗时 `0.0s`）：
  - `gimli_hash_empty_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper bernstein2017gimli
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
