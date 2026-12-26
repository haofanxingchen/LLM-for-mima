---
name: paper-eprint-2018-357-sifa-aes
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Hannes Gross, Stefan Mangard, Florian Mendel, Robert Primas (2018, eprint-2018-357-sifa) - Statistical Ineffective Fault Attacks on Masked AES with Fault Countermeasures"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-H, eprint-2018-357-sifa]
---

# 论文复现指南：Statistical Ineffective Fault Attacks on Masked AES with Fault Countermeasures（2018）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Hannes Gross, Stefan Mangard, Florian Mendel, Robert Primas, *"Statistical Ineffective Fault Attacks on Masked AES with Fault Countermeasures"*（ASIACRYPT 2018 / ePrint 2018/357，2018，库内 slug `eprint-2018-357-sifa`，链接 `https://eprint.iacr.org/2018/357`）。
- **分类与目标原语**：`1.1-H`（代数、故障注入与白盒分析）｜涉及原语：`aes`。
- **严格边界**：在单比特 stuck-at-0 故障模型下仿真统计无效故障（SIFA）分布偏差，验证无效故障样本 100% 泄露目标比特为 0。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：验证有限域代数次数增长、MixColumns 故障列空间收缩（DFA）、无效故障统计偏差（SIFA）或仿射编码不变量。
2. **摘要要点**：提出统计无效故障攻击（SIFA）：利用故障检测机制丢弃错误密文后剩余“无效故障”密文的分布偏差， 同时穿透掩码（Masking）与冗余检测两种物理防护机制，成为物理实现安全的核心攻击范式。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2018-357-sifa`，实测耗时 `0.0s`）：
  - `ineffective_faults`: `527`
  - `lsb_zero_given_ineffective`: `1.0`
  - `sei_perfect_leakage`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2018-357-sifa
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
