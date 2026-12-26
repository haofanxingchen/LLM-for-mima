---
name: paper-rfc7801-kuznyechik
description: "Paper reproduction playbook for V. Dolmatov (Ed.) (2016, rfc7801-kuznyechik) - GOST R 34.12-2015: Block Cipher Kuznyechik (IETF RFC 7801)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, KUZNYECHIK, 1.3-B, rfc7801-kuznyechik]
---

# 论文复现指南：GOST R 34.12-2015: Block Cipher Kuznyechik (IETF RFC 7801)（2016）

## 1. 论文信息与边界声明
- **论文**：V. Dolmatov (Ed.), *"GOST R 34.12-2015: Block Cipher Kuznyechik (IETF RFC 7801)"*（IETF RFC 7801，2016，库内 slug `rfc7801-kuznyechik`，链接 `https://datatracker.ietf.org/doc/html/rfc7801`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`kuznyechik`。
- **严格边界**：核验 GOST R 34.12-2015 / RFC 7801 官方标准测试向量，并验证 16 字节 MDS 线性层 L 的单字节全扩散（分支数 17）与精确可逆性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：Official IETF specification of the Russian 128-bit SPN block cipher Kuznyechik with 256-bit key, 8-bit S-box pi, and 16-byte MDS linear transformation.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc7801-kuznyechik`，实测耗时 `0.027s`）：
  - `rfc7801_kat_ok`: `True`
  - `mds_single_byte_active_outputs`: `16`
  - `mds_branch_number`: `17`
  - `l_invertible_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc7801-kuznyechik
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
