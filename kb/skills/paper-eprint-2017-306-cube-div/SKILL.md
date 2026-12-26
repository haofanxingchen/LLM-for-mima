---
name: paper-eprint-2017-306-cube-div
description: "Paper reproduction playbook for Yosuke Todo, Takanori Isobe, Yonglin Hao, Willi Meier (2017, eprint-2017-306) - Cube Attacks on Non-Blackbox Polynomials Based on Division Property (Full Version)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TRIVIUM, 1.1-E, eprint-2017-306]
---

# 论文复现指南：Cube Attacks on Non-Blackbox Polynomials Based on Division Property (Full Version)（2017）

## 1. 论文信息与边界声明
- **论文**：Yosuke Todo, Takanori Isobe, Yonglin Hao, Willi Meier, *"Cube Attacks on Non-Blackbox Polynomials Based on Division Property (Full Version)"*（ePrint 2017/306，2017，库内 slug `eprint-2017-306`，链接 `https://eprint.iacr.org/2017/306`）。
- **分类与目标原语**：`1.1-E`｜涉及原语：`trivium`。
- **严格边界**：核验 Trivium 80-bit 流密码初始化后非退化密钥流生成；非 800+ 轮完整超多项式恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：The cube attack is a powerful cryptanalytic technique and is especially powerful against stream ciphers. Since we need to analyze the complicated structure of a stream cipher in the cube attack, the cube attack basically analyzes it by regarding it as a blackbox. Therefore, the cube attack is an experimental attack, and we cannot evaluate the security when the size of cube exceeds an experimental range, e.g., 40. In this paper, we propose cube attacks on non-blackbox polynomials. Our attacks are developed by using the division property, which is recently applied to various block ciphers. The clear advantage is that we can exploit large cube sizes because it never regards the cipher as a blackbox. We apply the new cube attack to Trivium, Grain128a, ACORN and Kreyvium. As a result, the secret keys of 832-round Trivium, 183-round Grain128a, 704-round ACORN and 872-round Kreyvium are recovered. These attacks are the current best key-recovery attack against these ciphers.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2017-306`，实测耗时 `0.005s`）：
  - `trivium_ks_hex`: `fbe0bf265859051b517a2e4e239fc97f`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2017-306
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
