---
name: paper-cfrg-xchacha20
description: "Paper reproduction playbook for Scott Arciszewski (2020, cfrg-xchacha20-draft) - XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, XCHACHA20, 1.3-G, cfrg-xchacha20-draft]
---

# 论文复现指南：XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305（2020）

## 1. 论文信息与边界声明
- **论文**：Scott Arciszewski, *"XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305"*（IETF CFRG Internet-Draft，2020，库内 slug `cfrg-xchacha20-draft`，链接 `https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha`）。
- **分类与目标原语**：`1.3-G`｜涉及原语：`xchacha20`。
- **严格边界**：核验 IETF CFRG HChaCha20/XChaCha20 官方测试向量并实测 192-bit 扩展 Nonce 单比特雪崩。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Specifies XChaCha20 using HChaCha20 subkey derivation to safely support 192-bit randomly generated nonces.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper cfrg-xchacha20-draft`，实测耗时 `0.0s`）：
  - `cfrg_hchacha20_kat_ok`: `True`
  - `subkey_1bit_nonce_diff_hw_256b`: `122`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper cfrg-xchacha20-draft
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
