---
name: paper-rfc8891-magma
description: "Paper reproduction playbook for V. Dolmatov (Ed.), D. Pichulin (2020, rfc8891-magma) - GOST R 34.12-2015: Block Cipher Magma (IETF RFC 8891)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MAGMA, 1.3-B, rfc8891-magma]
---

# 论文复现指南：GOST R 34.12-2015: Block Cipher Magma (IETF RFC 8891)（2020）

## 1. 论文信息与边界声明
- **论文**：V. Dolmatov (Ed.), D. Pichulin, *"GOST R 34.12-2015: Block Cipher Magma (IETF RFC 8891)"*（IETF RFC 8891，2020，库内 slug `rfc8891-magma`，链接 `https://datatracker.ietf.org/doc/html/rfc8891`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`magma`。
- **严格边界**：核验 GOST R 34.12-2015 / RFC 8891 Magma 官方向量并审计全部 8 套 4-bit S 盒差分均匀度。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Official IETF specification of the Russian 64-bit Feistel standard Magma (GOST R 34.12-2015) with 256-bit key and 8 standardized 4-bit S-boxes.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc8891-magma`，实测耗时 `0.017s`）：
  - `rfc8891_kat_ok`: `True`
  - `sbox_dus`: `[4, 4, 4, 4, 4, 4, 4, 4]`
  - `max_sbox_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc8891-magma
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
