---
name: paper-eprint-2015-429-led-reduced
description: "Paper reproduction playbook for Ivica Nikolić, Lei Wang, Shuang Wu (2015, eprint-2015-429) - Cryptanalysis of Round-Reduced LED"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, LED, 1.1-A, eprint-2015-429]
---

# 论文复现指南：Cryptanalysis of Round-Reduced LED（2015）

## 1. 论文信息与边界声明
- **论文**：Ivica Nikolić, Lei Wang, Shuang Wu, *"Cryptanalysis of Round-Reduced LED"*（ePrint 2015/429，2015，库内 slug `eprint-2015-429`，链接 `https://eprint.iacr.org/2015/429`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`led`。
- **严格边界**：核验 LED-64 双向加解密一致性；非降轮完整密钥恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We present known-plaintext single-key and chosen-key attacks on round-reduced LED-64 and LED-128. We improve the previous single-key 4-step attack on LED-128, show single-key attacks on 6 steps of LED-128, and obtain chosen-key differential distinguishers for 5-step LED-64 and 8/9-step LED-128. A random-difference distinguisher penetrates 10 of the total 12 steps of LED-128.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2015-429`，实测耗时 `0.004s`）：
  - `led64_roundtrip_ok`: `True`
  - `led64_ct`: `efbbbd6d368b8999`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2015-429
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
