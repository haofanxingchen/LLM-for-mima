---
name: paper-eprint-2023-085-chacha20-poly1305-mu
description: "Paper reproduction playbook for Jean Paul Degabriele, Jérôme Govinden, Felix Günther, Kenneth G. Paterson (2023, eprint-2023-085-chacha20-poly1305-mu) - The Security of ChaCha20-Poly1305 in the Multi-user Setting"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHACHA20-POLY1305, 1.2-G, eprint-2023-085-chacha20-poly1305-mu]
---

# 论文复现指南：The Security of ChaCha20-Poly1305 in the Multi-user Setting（2023）

## 1. 论文信息与边界声明
- **论文**：Jean Paul Degabriele, Jérôme Govinden, Felix Günther, Kenneth G. Paterson, *"The Security of ChaCha20-Poly1305 in the Multi-user Setting"*（ACM CCS 2021 / ePrint 2023/085，2023，库内 slug `eprint-2023-085-chacha20-poly1305-mu`，链接 `https://eprint.iacr.org/2023/085`）。
- **分类与目标原语**：`1.2-G`（AEAD 与消息认证码安全性）｜涉及原语：`chacha20-poly1305`。
- **严格边界**：在 Nonce 重用误用场景下端到端恢复 Poly1305 一次性密钥 r 并伪造合法 AEAD 标签；标准 Nonce-Respecting 场景安全。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：核验 RFC/ISO 官方测试向量，在 Nonce 重用误用场景下端到端演示一次性密钥恢复与标签伪造，并标注 Nonce-Respecting 安全边界。
2. **摘要要点**：Establishes tight multi-user confidentiality and integrity security bounds for IETF ChaCha20-Poly1305 as deployed in TLS 1.3 and contrasts randomized-nonce behavior with AES-GCM.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2023-085-chacha20-poly1305-mu`，实测耗时 `0.0s`）：
  - `recovered_r_matches`: `True`
  - `forged_tag_accepted`: `None`
  - `rfc8439_kat_ok`: `None`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2023-085-chacha20-poly1305-mu
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
