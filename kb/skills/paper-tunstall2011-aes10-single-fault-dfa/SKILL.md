---
name: paper-tunstall2011-aes10-single-fault-dfa
description: Single-fault Round-8 DFA on FULL 10-round AES-128 (Mukhopadhyay AFRICACRYPT 2009; Tunstall-Mukhopadhyay-Ali WISTP 2011) recovering the unique 128-bit master key from literally 1 single-byte fault via 24-bit MITM key-schedule coupling.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 10-round, DFA, single-fault, WISTP-2011, AFRICACRYPT-2009]
---

# 论文复现指南：完整 10 轮 AES-128 单故障（1-Fault）第 8 轮 DFA 全密钥恢复（WISTP 2011）

## 1. 论文信息与边界声明
- **论文**：
  1. Debdeep Mukhopadhyay, *"An Improved Fault Based Attack of the Advanced Encryption Standard"*（AFRICACRYPT 2009）；
  2. Michael Tunstall, Debdeep Mukhopadhyay, Subidh Ali, *"Differential Fault Analysis of the Advanced Encryption Standard Using a Single Fault"*（WISTP 2011）。
- **复现范围**：对**真实完整 10/10 轮 128-bit AES-128**，仅在第 8 轮 MixColumns 前注入**1 次单字节故障**，通过两阶段过滤 + 第 9 轮密钥扩展 24-bit 中间相遇，在约 9.7 秒内恢复唯一 128-bit 主密钥。
- **严格边界**：本攻击属于**物理故障注入（DFA）模型**，并非纯黑盒单密钥密码分析；标准单密钥纯黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
1. **阶段一（第 10 轮列过滤）**：单次 R8 单字节故障经 R8 MC 与 R9 SR 扩散至 R9 全部 4 列，每列 1 个活跃字节，从而将 $K_{10}$ 的 4 个逆对角各自从 $2^{32}$ 压至约 $2^8$（共 $2^{32}$ 组合）。
2. **阶段二（第 9 轮等效轮密钥 24-bit MITM）**：利用 $K'_9 = \text{InvMC}(K_9)$ 中 $K'_9[7], K'_9[10], K'_9[13]$ 仅线性依赖 $K_{10}$ 的性质，对每个候选故障值 $f \in \{1..255\}$ 将 4 组候选拆分为 $(L_0, L_1)$ 与 $(L_2, L_3)$ 在 24-bit 签名上中间相遇，再用 $K'_9[0]$ 做 8-bit 过滤，将 $2^{32}$ 空间直接坍缩至约 $2^8$ 个完整 128-bit 候选，最终由 1 组正常密文锁定唯一主密钥。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_8to10r_feasible.py` 中的 `dfa_10r_aes128_single_fault`（CLI `symagent aes-8to10r-feasible --mode dfa1`）。
- **实测结果**：仅注入 **1 次单字节故障**，阶段一 4 列候选 `[496, 496, 240, 512]`，阶段二仅需 **`450` 次**完整主密钥重加密校验即唯一恢复 128-bit 主密钥 `a31c06bd463e3923bc1aadbde48b1697`（耗时 **9.67 秒**）。

## 4. 复现关键要点与易错陷阱
- **必须使用等效轮密钥 $K'_9 = \text{InvMC}(K_9)$**：因为第 9 轮 `AddRoundKey(K9)` 位于 `MixColumns` 之后，逆向剥离时必须对 $K_9$ 应用 `InvMC` 才能与 R9 输入的 4 字节差分 `(2f, f, f, 3f)` 直接对齐。

## 5. 复现命令与关联文件
```powershell
symagent aes-8to10r-feasible --mode dfa1 --seed 42
pytest tests/test_aes_8to10r_feasible.py -k single_fault
```
- 实现：`src/symagent/analysis/aes_8to10r_feasible.py`
- 测试：`tests/test_aes_8to10r_feasible.py`
