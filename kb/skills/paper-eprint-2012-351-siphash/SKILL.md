---
name: paper-eprint-2012-351-siphash
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Daniel J. Bernstein (2012, eprint-2012-351-siphash) - SipHash: a fast short-input PRF"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIPHASH, 1.3-B, eprint-2012-351-siphash]
---

# 论文复现指南：SipHash: a fast short-input PRF（2012）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Daniel J. Bernstein, *"SipHash: a fast short-input PRF"*（INDOCRYPT 2012 / ePrint 2012/351，2012，库内 slug `eprint-2012-351-siphash`，链接 `https://eprint.iacr.org/2012/351`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`siphash`。
- **严格边界**：核验 SipHash-2-4 官方参考标签与 2 轮 SipRound 差分扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：提出面向短消息与哈希表防 Hash-Flooding DoS 攻击的 ARX 伪随机函数 SipHash（默认 SipHash-2-4）， 已被 Linux 内核、Python、Rust 与 Ruby 广泛采用。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2012-351-siphash`，实测耗时 `0.001s`）：
  - `siphash_empty_tag`: `310e0edd47db6f72`
  - `siphash_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2012-351-siphash
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
