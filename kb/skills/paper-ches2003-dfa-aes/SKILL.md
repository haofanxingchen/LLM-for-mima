---
name: paper-ches2003-dfa-aes
description: "Paper reproduction playbook for Gilles Piret, Jean-Jacques Quisquater (2003, ches2003-piret-quisquater-dfa-aes) - A Differential Fault Attack Technique against SPN Structures, with Application to the AES and KHAZAD"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-H, ches2003-piret-quisquater-dfa-aes]
---

# 论文复现指南：A Differential Fault Attack Technique against SPN Structures, with Application to the AES and KHAZAD（2003）

## 1. 论文信息与边界声明
- **论文**：Gilles Piret, Jean-Jacques Quisquater, *"A Differential Fault Attack Technique against SPN Structures, with Application to the AES and KHAZAD"*（CHES 2003 (LNCS 2779)，2003，库内 slug `ches2003-piret-quisquater-dfa-aes`，链接 `https://doi.org/10.1007/978-3-540-45238-6_7`）。
- **分类与目标原语**：`1.1-H`（代数、故障注入与白盒分析）｜涉及原语：`aes`。
- **严格边界**：精确验证 AES 末轮 MixColumns 前单字节故障产生的 255 种合法列差分空间（将 4 字节密钥空间从 2^32 降至 2^7.99）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：验证有限域代数次数增长、MixColumns 故障列空间收缩（DFA）、无效故障统计偏差（SIFA）或仿射编码不变量。
2. **摘要要点**：奠基性 SPN 差分故障攻击（DFA）工作：在 AES 倒数第二轮 MixColumns 前注入仅 2 个单字节随机故障即可 以极低计算量唯一恢复完整 128-bit 密钥。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper ches2003-piret-quisquater-dfa-aes`，实测耗时 `0.0s`）：
  - `possible_single_byte_fault_columns`: `255`
  - `search_space_reduction_log2`: `24.006`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper ches2003-piret-quisquater-dfa-aes
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
