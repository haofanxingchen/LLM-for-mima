---
name: paper-aes128-7r-impossible
description: "Paper reproduction playbook for Hamid Mala, Mohammad Dakhilalian, Vincent Rijmen, Mahmoud Modarres-Hashemi (2010, doi-10-1007-978-3-642-17401-8-20) - Improved Impossible Differential Cryptanalysis of 7-Round AES-128"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-D, doi-10-1007-978-3-642-17401-8-20]
---

# 论文复现指南：Improved Impossible Differential Cryptanalysis of 7-Round AES-128（2010）

## 1. 论文信息与边界声明
- **论文**：Hamid Mala, Mohammad Dakhilalian, Vincent Rijmen, Mahmoud Modarres-Hashemi, *"Improved Impossible Differential Cryptanalysis of 7-Round AES-128"*（DOI 10.1007/978-3-642-17401-8_20，2010，库内 slug `doi-10-1007-978-3-642-17401-8-20`，链接 `https://doi.org/10.1007/978-3-642-17401-8_20`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`aes`。
- **严格边界**：精确验证 AES MixColumns over GF(2^8) 的单字节 MDS 分支数=5（4 轮不可能差分矛盾核心）；非 7 轮完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1007-978-3-642-17401-8-20`，实测耗时 `0.0s`）：
  - `aes_mixcolumns_single_byte_bn`: `5`
  - `mds_bn_exact_5`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1007-978-3-642-17401-8-20
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
