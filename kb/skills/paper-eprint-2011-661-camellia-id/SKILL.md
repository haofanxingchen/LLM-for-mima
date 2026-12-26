---
name: paper-eprint-2011-661-camellia-id
description: "Paper reproduction playbook for Dongxia Bai, Leibo Li (2011, eprint-2011-661) - New Impossible Differential Attacks on Camellia"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CAMELLIA, 1.1-D, eprint-2011-661]
---

# 论文复现指南：New Impossible Differential Attacks on Camellia（2011）

## 1. 论文信息与边界声明
- **论文**：Dongxia Bai, Leibo Li, *"New Impossible Differential Attacks on Camellia"*（ePrint 2011/661，2011，库内 slug `eprint-2011-661`，链接 `https://eprint.iacr.org/2011/661`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`camellia`。
- **严格边界**：核验 RFC 3713 Camellia-128 官方标准测试向量；非 11–14 轮完整不可能差分密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：We propose several new 7-round impossible differentials of Camellia with 2 FL/FL^-1 layers, which turn out to be the first 7-round impossible differentials with 2 FL/FL^-1 layers. Combined with early abort and key-schedule considerations, we achieve impossible differential attacks on 11-round Camellia-128, 11-round Camellia-192, 12-round Camellia-192, and 14-round Camellia-256, with time complexity 2^123.6, 2^121.7, 2^171.4 and 2^238.2 respectively.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2011-661`，实测耗时 `0.001s`）：
  - `camellia128_rfc3713_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2011-661
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
