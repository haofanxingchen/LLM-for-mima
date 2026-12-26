---
name: paper-eprint-2022-268-bellare-hoang
description: "Paper reproduction playbook for Mihir Bellare, Viet Tung Hoang (2022, eprint-2022-268-bellare-hoang-committing) - Efficient Schemes for Committing Authenticated Encryption"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES-GCM, 1.2-G, eprint-2022-268-bellare-hoang-committing]
---

# 论文复现指南：Efficient Schemes for Committing Authenticated Encryption（2022）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Viet Tung Hoang, *"Efficient Schemes for Committing Authenticated Encryption"*（EUROCRYPT 2022 / ePrint 2022/268，2022，库内 slug `eprint-2022-268-bellare-hoang-committing`，链接 `https://eprint.iacr.org/2022/268`）。
- **分类与目标原语**：`1.2-G`｜涉及原语：`aes-gcm`。
- **严格边界**：通过 CTX 哈希承诺变换 H(K||N||C||T) 演示为 AES-GCM 补充密钥承诺性的可验证构造。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：建立承诺型认证加密（CMT-1 / CMT-4）的严格形式化安全定义，并给出通用高效转换构造， 在几乎不损失吞吐量的前提下为现有 AEAD 模式提供上下文与密钥承诺安全保障。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2022-268-bellare-hoang-committing`，实测耗时 `0.0s`）：
  - `ctx_commit_tag_len`: `16`
  - `key_change_breaks_commitment`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2022-268-bellare-hoang-committing
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`
