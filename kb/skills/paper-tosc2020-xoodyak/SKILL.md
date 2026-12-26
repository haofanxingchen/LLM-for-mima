---
name: paper-tosc2020-xoodyak
description: "Paper reproduction playbook for Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer (2020, tosc2020-xoodyak) - Xoodyak, a Lightweight Cryptographic Scheme"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, XOODYAK, 1.3-B, tosc2020-xoodyak]
---

# 论文复现指南：Xoodyak, a Lightweight Cryptographic Scheme（2020）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer, *"Xoodyak, a Lightweight Cryptographic Scheme"*（IACR ToSC 2020(S1) / NIST LWC Finalist，2020，库内 slug `tosc2020-xoodyak`，链接 `https://tosc.iacr.org/index.php/ToSC/article/view/8615`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`xoodyak`。
- **严格边界**：核验 NIST LWC 决赛候选 Xoodyak-Hash 官方向量与 Xoodyak-AEAD Cyclist 双向加解密。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Introduces the NIST LWC finalist Xoodyak and its Cyclist mode of operation built on the 384-bit Xoodoo permutation.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper tosc2020-xoodyak`，实测耗时 `0.001s`）：
  - `lwc_hash_kat_ok`: `True`
  - `cyclist_aead_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper tosc2020-xoodyak
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
