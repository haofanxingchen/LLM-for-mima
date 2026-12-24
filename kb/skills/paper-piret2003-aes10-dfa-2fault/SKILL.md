---
name: paper-piret2003-aes10-dfa-2fault
description: Paper reproduction playbook for Piret-Quisquater (CHES 2003) / Mukhopadhyay (AFRICACRYPT 2009) 2-fault Round-8 DFA recovering full 10-round AES-128 master key in ~34ms (fault model only, NOT black-box).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, DFA, fault-analysis, Piret-Quisquater, CHES-2003, 10-round]
---

# 论文复现指南：完整 10 轮 AES-128 双故障差分故障分析（CHES 2003 / AFRICACRYPT 2009）

## 1. 论文信息与边界声明
- **论文**：Gilles Piret, Jean-Jacques Quisquater, *"A Differential Fault Attack Technique against SPN Structures, with Application to the AES and KHAZAD"*（CHES 2003，`piret2003dfa`），以及 Debdeep Mukhopadhyay（AFRICACRYPT 2009）将故障点前移至第 8 轮 MixColumns 之前实现 **仅 2 个故障密文** 恢复完整 10 轮 AES-128 主密钥。
- **复现范围**：在完整 10/10 轮标准 AES-128 上，向第 8 轮 MixColumns 之前注入单字节随机故障，仅用 **2 个故障密文**（相对平台此前末轮单比特 DFA 的 80 个故障密文降低 **40 倍**），在纯 Python 中约 **34 毫秒** 恢复全部 128-bit 主密钥并经独立 10 轮重加密复核。
- **严格边界**：本实验属于**物理故障注入模型（DFA）**，攻击者必须具备向第 8 轮 MixColumns 输入注入单字节故障的能力；**绝不是**标准无故障单密钥黑盒 AES-128 破解。

## 2. 论文核心思想
1. **1 字节故障扩散覆盖全状态 16 字节**：
   - 在第 8 轮 MixColumns 输入注入 1 个单字节非零故障 $f \in \{1..255\}$，经第 8 轮 MixColumns 扩散为同列的 4 个活跃字节；
   - 经第 8 轮 AddRoundKey、第 9 轮 SubBytes 与 ShiftRows 后，这 4 个故障字节精确落入第 9 轮 MixColumns 输入的 **4 个不同列**（每列恰有 1 个非零故障字节）；
   - 再经第 9 轮 MixColumns，每一列输出的 4 个字节差分严格满足已知 $\mathrm{GF}(2^8)$ MDS 列乘子关系 $(2,1,1,3)\cdot f'$（或其循环移位），并经第 10 轮 ShiftRows 映射到密文的 4 个固定逆移位列位置。
2. **2 个故障密文即可唯一锁定全部 128-bit 末轮密钥 $K_{10}$**：
   - 单个故障密文利用 MDS 列方程即可把每列 $2^{32}$ 密钥空间压缩至约 $2^8 \sim 2^{10}$ 个候选；
   - 取 **2 个独立故障密文** 的候选交集后，每列期望仅剩约 1 个唯一候选（实测四列候选数 `[1, 1, 1, 1]`），随后反向 AES-128 密钥编排即得完整主密钥。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_10r_frontier.py`（CLI 入口 `symagent aes-10r-frontier`）
- **实测结果**（`symagent aes-10r-frontier --mode dfa2 --key 000102030405060708090a0b0c0d0e0f --seed 42`）：
  - 轮数：**10 / 10 完整轮**；
  - 故障密文数：**2 个**（攻击者无需知晓故障列位置，自动对 4 种可能行号取并集再跨故障取交集）；
  - 四列交集后候选数：`[1, 1, 1, 1]`（仅测试 1 个组合）；
  - 恢复主密钥：`000102030405060708090a0b0c0d0e0f`（`key_matched = True, verified = True`），耗时 **0.0342 秒**。
- **同期黑盒 10 轮 Biclique 子空间验证**（`--mode biclique`）：在同一模块中实现了 Bogdanov–Khovratovich–Rechberger（ASIACRYPT 2011）第 10 轮独立 Biclique + 第 9 轮状态字节 0 部分匹配，在 $2^{12}$ 密钥子空间内实测验证恢复主密钥，同时明确全空间仍需 $2^{126.18}$ 次 AES（非实用黑盒破解）。

## 4. 复现关键要点与易错陷阱
- **必须用 `bytes(st10) == ct` 校验密文**：平台 `aes.py` 内部 `_add_round_key` 返回 `list[int]`，直接与 `bytes` 比对会误判 `False`。
- **MixColumns 列乘子顺序**：故障位于第 $r \in \{0,1,2,3\}$ 行时，MixColumns 输出 4 字节差分乘子为矩阵第 $r$ 列：`(2,1,1,3)`、`(3,2,1,1)`、`(1,3,2,1)`、`(1,1,3,2)`。
- **严守模型边界**：答辩与论文中必须把“故障注入模型下的 10 轮 2 故障实跑恢复”与“标准黑盒 10 轮仍无实用破解（最佳仍是 $2^{126.01}$–$2^{126.18}$ Biclique）”清晰分栏展示。

## 5. 复现命令与关联文件
```powershell
symagent aes-10r-frontier --mode both --key 000102030405060708090a0b0c0d0e0f --seed 42
pytest tests/test_aes_10r_frontier.py
```
- 实现：`src/symagent/analysis/aes_10r_frontier.py`
- 测试：`tests/test_aes_10r_frontier.py`
- 文档：`docs/aes-9-10-rounds.md`、`docs/aes-blackbox-10-round-campaign.md`
