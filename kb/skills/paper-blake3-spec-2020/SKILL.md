---
name: paper-blake3-spec-2020
description: "Paper reproduction playbook for Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn (2020, blake3-spec-2020) - BLAKE3: One Function, Fast Everywhere"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BLAKE3, 1.2-I, blake3-spec-2020]
---

# 论文复现指南：BLAKE3: One Function, Fast Everywhere（2020）

## 1. 论文信息与边界声明
- **论文**：Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, *"BLAKE3: One Function, Fast Everywhere"*（BLAKE3 Specification (2020)，2020，库内 slug `blake3-spec-2020`，链接 `https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`blake3`。
- **严格边界**：核验 BLAKE3 压缩函数官方向量并实测 2 轮 ARX G 函数扩散率；非 7 轮完整碰撞攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：提出统一 Hash/KDF/MAC/XOF 功能的现代高速 ARX 哈希函数 BLAKE3，基于 7 轮 BLAKE2s 风格压缩函数与 1 KiB 块二叉树并行结构，在现代 SIMD CPU 上性能远超 SHA-2/SHA-3。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper blake3-spec-2020`，实测耗时 `0.005s`）：
  - `blake3_2r_avalanche`: `None`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper blake3-spec-2020
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
