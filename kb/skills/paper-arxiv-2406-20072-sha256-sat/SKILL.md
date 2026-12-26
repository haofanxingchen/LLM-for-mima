---
name: paper-arxiv-2406-20072-sha256-sat
description: "Paper reproduction playbook for Nahiyan Alamgir, Saeed Nejati, Curtis Bright (2024, arxiv-2406-20072) - SHA-256 Collision Attack with Programmatic SAT"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA256, 1.2-I, arxiv-2406-20072]
---

# 论文复现指南：SHA-256 Collision Attack with Programmatic SAT（2024）

## 1. 论文信息与边界声明
- **论文**：Nahiyan Alamgir, Saeed Nejati, Curtis Bright, *"SHA-256 Collision Attack with Programmatic SAT"*（arXiv 2406.20072，2024，库内 slug `arxiv-2406-20072`，链接 `https://arxiv.org/abs/2406.20072`）。
- **分类与目标原语**：`1.2-I`（杂凑函数碰撞与压缩函数分析）｜涉及原语：`sha256`。
- **严格边界**：精确计算 32-bit 模加 xdp+ 在 MSB 抵消（概率 1）与 LSB 抵消（概率 0.5）下的权重，验证程序化 SAT 建模基元。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验标准杂凑测试向量并验证压缩函数步级差分扩散、模加 MSB 概率 1 基元或双线结构特性，严格区分降步/半自由起始与标准 IV 全轮碰撞。
2. **摘要要点**：Cryptographic hash functions play a crucial role in ensuring data security, generating fixed-length hashes from variable-length inputs. The hash function SHA-256 is trusted for data security due to its resilience after over twenty years of intense scrutiny. One of its critical properties is collision resistance, meaning that it is infeasible to find two different inputs with the same hash. Currently, the best SHA-256 collision attacks use differential cryptanalysis to find collisions in simplified versions of SHA-256 that are reduced to have fewer steps, making it feasible to find collisions. In this paper, we use a satisfiability (SAT) solver as a tool to search for step-reduced SHA-256 collisions, and dynamically guide the solver with the aid of a computer algebra system (CAS) used to detect inconsistencies and deduce information that the solver would otherwise not detect on its own. Our hybrid SAT + CAS solver significantly outperformed a pure SAT approach, enabling us to find collisions in step-reduced SHA-256 with significantly more steps. Using SAT + CAS, we find a 38-step collision of SHA-256 with a modified initialization vector -- something first found by a highly sophisticated search tool of Mendel, Nad, and Schläffer. Conversely, a pure SAT approach could find collisions for no more than 28 steps. However, our work only uses the SAT solver CaDiCaL and its programmatic interface IPASIR-UP.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper arxiv-2406-20072`，实测耗时 `0.0s`）：
  - `xdp_add_lsb_cancel`: `0.5`
  - `xdp_add_msb_cancel`: `1.0`
  - `msb_prob_exact_1`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper arxiv-2406-20072
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
