---
name: paper-rfc9861-turboshake-kt
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer, Benoît Viguier (2025, rfc9861-turboshake) - TurboSHAKE (IETF RFC 9861 / IRTF CFRG)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TURBOSHAKE, KANGAROOTWELVE, 1.2-I, rfc9861-turboshake]
---

# 论文复现指南：TurboSHAKE (IETF RFC 9861 / IRTF CFRG)（2025）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer, Benoît Viguier, *"TurboSHAKE (IETF RFC 9861 / IRTF CFRG)"*（IETF RFC 9861，2025，库内 slug `rfc9861-turboshake`，链接 `https://datatracker.ietf.org/doc/html/rfc9861`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`turboshake`, `kangarootwelve`。
- **严格边界**：核验 IETF RFC 9861 TurboSHAKE128 与 KangarooTwelve KT128 官方向量并实测 3 轮 Keccak-p[1600] 扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Specifies the 12-round Keccak-p[1600,12] extendable-output functions TurboSHAKE128 and TurboSHAKE256 for high-speed cryptographic hashing.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc9861-turboshake`，实测耗时 `0.031s`）：
  - `rfc9861_ts128_kat_ok`: `True`
  - `rfc9861_kt128_kat_ok`: `True`
  - `ts_3r_avalanche`: `0.50113`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc9861-turboshake
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
