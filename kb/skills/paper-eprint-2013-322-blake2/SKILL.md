---
name: paper-eprint-2013-322-blake2
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein (2013, eprint-2013-322-blake2) - BLAKE2: simpler, smaller, fast as MD5"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BLAKE2B, 1.2-I, eprint-2013-322-blake2]
---

# 论文复现指南：BLAKE2: simpler, smaller, fast as MD5（2013）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein, *"BLAKE2: simpler, smaller, fast as MD5"*（ACNS 2013 / ePrint 2013/322，2013，库内 slug `eprint-2013-322-blake2`，链接 `https://eprint.iacr.org/2013/322`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`blake2b`。
- **严格边界**：对比 BLAKE2b 1 轮与 3 轮 64-bit ARX 压缩函数差分雪崩增长；非完整 12 轮碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：在 SHA-3 决赛算法 BLAKE 基础上优化提出 BLAKE2b（64-bit）与 BLAKE2s（32-bit）高速 ARX 哈希族（RFC 7693）， 具备无长度扩展漏洞、内置密钥 MAC 与树并行哈希支持。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2013-322-blake2`，实测耗时 `0.004s`）：
  - `blake2b_1r_hw`: `216.5`
  - `blake2b_3r_hw`: `257.125`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2013-322-blake2
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
