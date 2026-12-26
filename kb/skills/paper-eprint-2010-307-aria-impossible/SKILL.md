---
name: paper-eprint-2010-307-aria-impossible
description: "Paper reproduction playbook for Ruilin Li, Bing Sun, Chao Li, Jianxiong You (2010, eprint-2010-307-aria-impossible) - Impossible Differential Cryptanalysis of SPN Ciphers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARIA, 1.1-D, eprint-2010-307-aria-impossible]
---

# 论文复现指南：Impossible Differential Cryptanalysis of SPN Ciphers（2010）

## 1. 论文信息与边界声明
- **论文**：Ruilin Li, Bing Sun, Chao Li, Jianxiong You, *"Impossible Differential Cryptanalysis of SPN Ciphers"*（ePrint 2010/307，2010，库内 slug `eprint-2010-307-aria-impossible`，链接 `https://eprint.iacr.org/2010/307`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`aria`。
- **严格边界**：核验 ARIA S1/S2 的 DU=4 与 BN=8 对合结构以及全轮单字节输入差分扩散活性；非完整 12 轮攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：Systematically investigates 4-round impossible differentials and structural bounds of SPN ciphers with non-MDS binary diffusion layers including ARIA.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2010-307-aria-impossible`，实测耗时 `0.066s`）：
  - `aria_full_active_bytes`: `16`
  - `aria_bn`: `8`
  - `aria_s1_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2010-307-aria-impossible
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
