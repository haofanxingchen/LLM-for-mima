---
name: paper-eprint-2012-591-present-led-biclique
description: "Paper reproduction playbook for Farzaneh Abed, Christian Forler, Eik List, Stefan Lucks, Jakob Wenzel (2013, eprint-2012-591) - Biclique Cryptanalysis of the PRESENT and LED Lightweight Ciphers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, LED, 1.1-F, eprint-2012-591]
---

# 论文复现指南：Biclique Cryptanalysis of the PRESENT and LED Lightweight Ciphers（2013）

## 1. 论文信息与边界声明
- **论文**：Farzaneh Abed, Christian Forler, Eik List, Stefan Lucks, Jakob Wenzel, *"Biclique Cryptanalysis of the PRESENT and LED Lightweight Ciphers"*（ePrint 2012/591，2013，库内 slug `eprint-2012-591`，链接 `https://eprint.iacr.org/2012/591`）。
- **分类与目标原语**：`1.1-F`｜涉及原语：`present`, `led`。
- **严格边界**：联合核验 PRESENT-80 与 LED-128 双向加解密与官方向量；非完整双团攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：In this paper, we analyze the resistance of the lightweight ciphers PRESENT, LED, and KLEIN to biclique attacks. Primarily, we describe attacks on the full-round versions PRESENT-80, PRESENT-128, LED-64, LED-128, KLEIN-80, and KLEIN-96. Our attacks have time complexities of $2^{79.49}$, $2^{127.32}$, $2^{63.58}$, $2^{127.42}$, $2^{79.00}$, and $2^{95.18}$ encryptions, respectively. In addition, we consider attacks on round-reduced versions of PRESENT and LED, to show the security margin for which an adversary can obtain an advantage of at least a factor of two compared to exhaustive search.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2012-591`，实测耗时 `0.007s`）：
  - `present_and_led_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2012-591
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
