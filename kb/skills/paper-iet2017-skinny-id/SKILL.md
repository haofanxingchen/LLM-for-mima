---
name: paper-iet2017-skinny-id
description: "Paper reproduction playbook for Dong Yang, Wen-Feng Qi, Hua-Jin Chen (2017, doi-10-1049-iet-ifs-2016-0488) - Impossible differential attacks on the SKINNY family of block ciphers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SKINNY, 1.1-D, doi-10-1049-iet-ifs-2016-0488]
---

# 论文复现指南：Impossible differential attacks on the SKINNY family of block ciphers（2017）

## 1. 论文信息与边界声明
- **论文**：Dong Yang, Wen-Feng Qi, Hua-Jin Chen, *"Impossible differential attacks on the SKINNY family of block ciphers"*（DOI 10.1049/iet-ifs.2016.0488，2017，库内 slug `doi-10-1049-iet-ifs-2016-0488`，链接 `https://doi.org/10.1049/iet-ifs.2016.0488`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`skinny`。
- **严格边界**：核验 SKINNY-64/64 官方标准测试向量（bb39dfb2429b8ac7）；非 18+ 轮完整不可能差分攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：SKINNY is a family of lightweight block ciphers proposed at CRYPTO 2016, which follows the TWEAKEY framework and takes a tweakey input. It is shown that SKINNY family not only has good hardware/software performances, but also provides strong security guarantees against differential/linear cryptanalysis. In this study, the authors study the security of SKINNY against the impossible differential attack. First, they get some properties of the subkeys of SKINNY by analysing its key schedule. Then, combining with the early‐abort technique and the greedy strategy, they present impossible differential attacks on SKINNY based on an 11‐round impossible differential. Let SKINNY‐ n ‐ k be the SKINNY cipher with n ‐bit block size and k ‐bit tweakey size. On the basis of their method, 17‐round SKINNY‐64‐64 (resp. SKINNY‐128‐128) can be broken in (resp.) 17‐round encryptions, 19‐round SKINNY‐64‐128 (resp. SKINNY‐128‐256) can be broken in (resp.) 19‐round encryptions and 21‐round SKINNY‐64‐192 (resp. SKINNY‐128‐384) can be broken in (resp.) 21‐round encryptions. To the best of their knowledge, these results are currently the best results with respect to the attacked rounds.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1049-iet-ifs-2016-0488`，实测耗时 `0.0s`）：
  - `skinny64_64_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1049-iet-ifs-2016-0488
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
