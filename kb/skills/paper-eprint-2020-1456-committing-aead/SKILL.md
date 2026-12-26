---
name: paper-eprint-2020-1456-committing-aead
description: "Paper reproduction playbook for Ange Albertini, Thai Duong, Shay Gueron, Stefan Kölbl, Atul Luykx, Sophie Schmieg (2022, eprint-2020-1456-committing-aead-albertini) - How to Abuse and Fix Authenticated Encryption Without Key Commitment"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES-GCM, 1.2-G, eprint-2020-1456-committing-aead-albertini]
---

# 论文复现指南：How to Abuse and Fix Authenticated Encryption Without Key Commitment（2022）

## 1. 论文信息与边界声明
- **论文**：Ange Albertini, Thai Duong, Shay Gueron, Stefan Kölbl, Atul Luykx, Sophie Schmieg, *"How to Abuse and Fix Authenticated Encryption Without Key Commitment"*（USENIX Security 2022 / ePrint 2020/1456，2022，库内 slug `eprint-2020-1456-committing-aead-albertini`，链接 `https://eprint.iacr.org/2020/1456`）。
- **分类与目标原语**：`1.2-G`｜涉及原语：`aes-gcm`。
- **严格边界**：记录标准 AES-GCM 缺乏密钥承诺（key-commitment=0）的协议边界并验证不同密钥标签分离性。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：揭示广泛部署的 AEAD（AES-GCM、ChaCha20-Poly1305 等）普遍缺乏密钥承诺性（Key Commitment）， 给出针对密码学存储、信封加密与消息滥用举报的多密钥碰撞实证攻击及低开销修复构造。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2020-1456-committing-aead-albertini`，实测耗时 `0.0s`）：
  - `distinct_keys_distinct_tags`: `True`
  - `aes_gcm_key_commitment_bits`: `0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2020-1456-committing-aead-albertini
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
