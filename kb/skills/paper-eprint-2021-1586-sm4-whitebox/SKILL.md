---
name: paper-eprint-2021-1586-sm4-whitebox
description: "Paper reproduction playbook for Jiqiang Lu, Jingyu Li, Zexuan Chen, Yanan Li (2021, eprint-2021-1586) - Cryptanalysis of a Type of White-Box Implementations of the SM4 Block Cipher"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SM4, 1.1-H, eprint-2021-1586]
---

# 论文复现指南：Cryptanalysis of a Type of White-Box Implementations of the SM4 Block Cipher（2021）

## 1. 论文信息与边界声明
- **论文**：Jiqiang Lu, Jingyu Li, Zexuan Chen, Yanan Li, *"Cryptanalysis of a Type of White-Box Implementations of the SM4 Block Cipher"*（ePrint 2021/1586，2021，库内 slug `eprint-2021-1586`，链接 `https://eprint.iacr.org/2021/1586`）。
- **分类与目标原语**：`1.1-H`（代数、故障注入与白盒分析）｜涉及原语：`sm4`。
- **严格边界**：验证 SM4 仿射编码白盒 S 盒保持差分均匀度 DU=4 与代数次数 7 不变的仿射不变量性质。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：验证有限域代数次数增长、MixColumns 故障列空间收缩（DFA）、无效故障统计偏差（SIFA）或仿射编码不变量。
2. **摘要要点**：The SM4 block cipher is a Chinese national standard and an ISO international standard. Since white-box cryptography has many real-life applications nowadays, a few white-box implementations of SM4 has been proposed, among which a type of constructions is  dominated, that uses a linear or affine diagonal block encoding to protect the original three 32-bit branches entering a round function and uses its inverse as the input encoding to the S-box layer. In this paper, we analyse the security of...

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2021-1586`，实测耗时 `0.022s`）：
  - `orig_du`: `4`
  - `encoded_du`: `4`
  - `invariants_preserved`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2021-1586
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
