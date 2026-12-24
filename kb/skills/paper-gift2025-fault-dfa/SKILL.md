---
name: paper-gift2025-fault-dfa
description: "Paper reproduction playbook for see DOI (2025, curated-2025-gift-tofa-fault) - ToFA: Towards Fault Analysis of GIFT and GIFT-like Ciphers Leveraging Truncated Impossible Differentials."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, DFA, fault-analysis, AES, key-recovery]
---

# 论文复现指南：分组密码差分故障分析（DFA / Fault Model）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"ToFA: Towards Fault Analysis of GIFT and GIFT-like Ciphers Leveraging Truncated Impossible Differentials"*（IACR TCHES 2025(3)，2025，库内 slug `curated-2025-gift-tofa-fault`，链接 `https://doi.org/10.46586/tches.v2025.i3.614-643`）。
- **复现边界**：Single-bit final-round input DFA on 10-round AES-128 (80 faulty ciphertexts); fault-injection model, NOT black-box break。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 差分故障分析（DFA）假设攻击者可在物理执行期间向末轮或倒数第二轮状态注入单比特/单字节故障，通过比对正常密文与故障密文差分反推 S 盒输入与末轮子密钥。
2. 在末轮 S 盒输入注入单比特故障时，仅需极少故障密文即可逐字节唯一锁定全部末轮子密钥。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `aes_fault.fault_attack(rounds=10, faults_per_byte=5, seed=42)` 在 10 轮 AES-128 末轮输入注入单比特故障（共 80 个故障密文），端到端恢复完整主密钥并经独立重加密与故障重放复核。
- **实测验证结果**（`symagent paper-repro --paper curated-2025-gift-tofa-fault`）：
  - `faulty_ciphertexts`: `80`
  - `key_matched`: `True`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- **强边界警告**：DFA 依赖物理故障注入能力，**绝不是**标准无故障黑盒 AES-128 破解。
- 故障注入位置（末轮 SubBytes 输入 vs 倒数第二轮 MixColumns 前）直接决定所需故障数与密钥恢复方程形式。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper curated-2025-gift-tofa-fault
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/aes_fault.py`
