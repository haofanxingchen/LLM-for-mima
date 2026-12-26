---
name: paper-beierle2020-sparkle-esch
description: "Paper reproduction playbook for Christof Beierle, Alex Biryukov, Luan Cardoso dos Santos, Johann Großschädl, Léo Perrin, Aleksei Udovenko, Vesselin Velichkov, Qingju Wang (2020, beierle2020sparkle-esch) - Lightweight AEAD and Hashing using the Sparkle Permutation Family (Schwaemm and Esch)"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SPARKLE, 1.3-B, beierle2020sparkle-esch]
---

# 论文复现指南：Lightweight AEAD and Hashing using the Sparkle Permutation Family (Schwaemm and Esch)（2020）

## 1. 论文信息与边界声明
- **论文**：Christof Beierle, Alex Biryukov, Luan Cardoso dos Santos, Johann Großschädl, Léo Perrin, Aleksei Udovenko, Vesselin Velichkov, Qingju Wang, *"Lightweight AEAD and Hashing using the Sparkle Permutation Family (Schwaemm and Esch)"*（IACR ToSC 2020(S1) / NIST LWC Finalist，2020，库内 slug `beierle2020sparkle-esch`，链接 `https://tosc.iacr.org/index.php/ToSC/article/view/8620`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`sparkle`。
- **严格边界**：核验 NIST LWC 决赛候选 Esch256 官方向量并实测 Sparkle384 4 步 ARX 海绵扩散。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Design and cryptanalysis of the NIST LWC finalist Sparkle permutation family, Schwaemm AEAD, and Esch256 hash built on Alzette ARX-boxes.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper beierle2020sparkle-esch`，实测耗时 `0.006s`）：
  - `lwc_kat_ok`: `True`
  - `sparkle_4step_avalanche`: `0.49967`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper beierle2020sparkle-esch
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
