---
name: paper-rfc7693-blake2-spec
description: "Paper reproduction playbook for Markku-Juhani O. Saarinen, Jean-Philippe Aumasson (2015, rfc7693-blake2-spec) - The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BLAKE2B, BLAKE2S, 1.2-I, rfc7693-blake2-spec]
---

# 论文复现指南：The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693)（2015）

## 1. 论文信息与边界声明
- **论文**：Markku-Juhani O. Saarinen, Jean-Philippe Aumasson, *"The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693)"*（IETF RFC 7693，2015，库内 slug `rfc7693-blake2-spec`，链接 `https://www.rfc-editor.org/rfc/rfc7693`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`blake2b`, `blake2s`。
- **严格边界**：联合核验 RFC 7693 BLAKE2b 与 BLAKE2s 官方向量及 2 轮 ARX 压缩函数扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Official IETF specification of BLAKE2b and BLAKE2s unkeyed hashing and keyed MAC modes, including compression function F, SIGMA permutations, and official test vectors.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc7693-blake2-spec`，实测耗时 `0.008s`）：
  - `blake2b_rfc7693_ok`: `True`
  - `blake2s_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc7693-blake2-spec
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
