---
name: paper-eprint-2014-986-rectangle-rk
description: "Paper reproduction playbook for Jinyong Shan, Lei Hu, Ling Song, Siwei Sun, Xiaoshuang Ma (2014, eprint-2014-986) - Related-Key Differential Attack on Round Reduced RECTANGLE-80"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, RECTANGLE, 1.1-A, eprint-2014-986]
---

# 论文复现指南：Related-Key Differential Attack on Round Reduced RECTANGLE-80（2014）

## 1. 论文信息与边界声明
- **论文**：Jinyong Shan, Lei Hu, Ling Song, Siwei Sun, Xiaoshuang Ma, *"Related-Key Differential Attack on Round Reduced RECTANGLE-80"*（ePrint 2014/986，2014，库内 slug `eprint-2014-986`，链接 `https://eprint.iacr.org/2014/986`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`rectangle`。
- **严格边界**：核验 RECTANGLE-80 位片 SPN 双向加解密一致性；非 19 轮完整相关密钥攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We find all 15-round differential characteristics with 26-30 active S-boxes for given input, output and round subkey differences, with total probability 2^-60.5. Extending the distinguisher two rounds backward and forward gives an attack on 19-round RECTANGLE-80 with data 2^62, time about 2^67.42 and memory 2^72.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2014-986`，实测耗时 `0.002s`）：
  - `rectangle80_roundtrip_ok`: `True`
  - `rectangle80_ct`: `2d96e354e8b10874`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2014-986
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
