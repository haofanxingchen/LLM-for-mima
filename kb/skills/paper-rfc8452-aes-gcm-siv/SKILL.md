---
name: paper-rfc8452-aes-gcm-siv
description: "Paper reproduction playbook for Shay Gueron, Adam Langley, Yehuda Lindell (2019, rfc8452-aes-gcm-siv) - AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES-GCM-SIV, 1.3-B, rfc8452-aes-gcm-siv]
---

# 论文复现指南：AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption（2019）

## 1. 论文信息与边界声明
- **论文**：Shay Gueron, Adam Langley, Yehuda Lindell, *"AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption"*（IETF RFC 8452，2019，库内 slug `rfc8452-aes-gcm-siv`，链接 `https://www.rfc-editor.org/rfc/rfc8452`）。
- **分类与目标原语**：`1.3-B`｜涉及原语：`aes-gcm-siv`。
- **严格边界**：核验 RFC 8452 AES-128-GCM-SIV 官方向量并验证同 Nonce 下不同明文生成独立合成 IV 与密文流。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：标准化抗 Nonce 重复误用的认证加密模式 AES-GCM-SIV，结合合成初始化向量（SIV）与小端多项式认证 POLYVAL， 避免传统 AES-GCM 在 Nonce 重用时的灾难性密钥与明文泄露。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper rfc8452-aes-gcm-siv`，实测耗时 `0.0s`）：
  - `rfc8452_kat_ok`: `True`
  - `distinct_tags_under_same_nonce`: `True`
  - `ciphertext_diff_hw_same_nonce`: `62`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper rfc8452-aes-gcm-siv
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
