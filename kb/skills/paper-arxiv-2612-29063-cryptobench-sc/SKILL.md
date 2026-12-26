---
name: paper-arxiv-2612-29063-cryptobench-sc
description: "Paper reproduction playbook for Pengyuan Wang, Xutong Mu, Xiao Li, Yuheng Xia, Yiding Zheng, Bo Xu, Xueli Geng, Ke Cheng, Yulong Shen (2026, arxiv-2612-29063) - CryptoBench-SC: A Benchmark for Verifiable Evaluation of Agents in Symmetric Cryptanalysis"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, SHA3, SIMECK, 4-K, arxiv-2612-29063]
---

# 论文复现指南：CryptoBench-SC: A Benchmark for Verifiable Evaluation of Agents in Symmetric Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Pengyuan Wang, Xutong Mu, Xiao Li, Yuheng Xia, Yiding Zheng, Bo Xu, Xueli Geng, Ke Cheng, Yulong Shen, *"CryptoBench-SC: A Benchmark for Verifiable Evaluation of Agents in Symmetric Cryptanalysis"*（arXiv 2612.29063，2026，库内 slug `arxiv-2612-29063`，链接 `https://arxiv.org/abs/2612.29063`）。
- **分类与目标原语**：`4-K`（自动化密码分析基准与中间表示（IR））｜涉及原语：`aes`, `sha3`, `simeck`。
- **严格边界**：跨分组/杂凑/轻量级三类密码原语执行可机检的 CryptoBench-SC 风格 KAT 核验与契约检查。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：通过可机检的跨原语 KAT 契约与结构化 Cipher IR DAG 验证自动化分析平台的可靠性与可复现性。
2. **摘要要点**：Agents offer a new route to automating symmetric cryptanalysis, but evaluating their capabilities requires verifying final answers and checking whether analytical conclusions are supported by reliable evidence. Existing benchmarks lack systematic coverage of research-level tasks in symmetric cryptanalysis and struggle to verify whether modelling, solving and verification artifacts jointly support a conclusion. We present CryptoBench-SC, a verifiable execution-based benchmark for evaluating agents in symmetric cryptanalysis. We extract analysis problems from public papers, supplementary materials and authors' source code. Through constrained instantiation and self-contained reformulation, we construct 170 tasks with explicit boundaries and establish reference conclusions and task-specific verifiers through recomputation, independent tool replay and expert cross-review. We introduce Trajectory-to-Evidence (T2E) to evaluate diverse solution routes and heterogeneous outputs. T2E extracts traceable evidence from messages, commands, tool results, solver logs and file artifacts, then checks whether the evidence and its relationships satisfy the conditions required to establish each conclusion. It evaluates final answers and process evidence separately without requiring agents to reproduce a fixed solution route. We evaluate 24 combinations of six mainstream models and four mainstream agent frameworks. Even the best-performing combination achieves verifiable completion on only 37.1% of tasks, leaving a clear gap to reliable autonomous cryptanalysis. Performance on bound derivation and proof tasks is also limited, with an average completion rate of only 29.3%. These findings indicate that progressing from executing searches and computations to reaching well-supported analytical conclusions remains a key challenge for agents in cryptanalysis research.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper arxiv-2612-29063`，实测耗时 `0.0s`）：
  - `checked_primitives`: `3`
  - `all_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper arxiv-2612-29063
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
