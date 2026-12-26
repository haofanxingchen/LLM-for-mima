---
name: paper-sac2002-whitebox-aes
description: "Paper reproduction playbook for Stanley Chow, Philip Eisen, Harold Johnson, Paul C. van Oorschot (2002, sac2002-chow-whitebox-aes) - White-Box Cryptography and an AES Implementation"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 1.1-H, sac2002-chow-whitebox-aes]
---

# 论文复现指南：White-Box Cryptography and an AES Implementation（2002）

## 1. 论文信息与边界声明
- **论文**：Stanley Chow, Philip Eisen, Harold Johnson, Paul C. van Oorschot, *"White-Box Cryptography and an AES Implementation"*（SAC 2002 (LNCS 2595)，2002，库内 slug `sac2002-chow-whitebox-aes`，链接 `https://doi.org/10.1007/3-540-36492-7_17`）。
- **分类与目标原语**：`1.1-H`｜涉及原语：`aes`。
- **严格边界**：验证白盒 AES 仿射编码 S 盒保持差分均匀度 DU=4 不变的仿射不变量特性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：开创白盒密码学方向：假设攻击者完全控制软件执行环境与内存，探讨如何通过查表网络与内外随机双射编码 在白盒模型中隐藏 AES 密钥，并引发后续 BGE 代数攻击与 DFA/DCA 攻防研究。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper sac2002-chow-whitebox-aes`，实测耗时 `0.021s`）：
  - `orig_du`: `4`
  - `encoded_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper sac2002-chow-whitebox-aes
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
