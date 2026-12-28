---
name: paper-wang2005-sha1-moddiff
description: Paper reproduction playbook for Wang, Yin & Yu (CRYPTO 2005, wang2005sha1) SHA-1 compression trace alignment and single-step message modification primitive.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA-1, hash, message-modification, modular-differential, CRYPTO-2005, wang2005sha1]
---

# 论文复现指南：SHA-1 压缩轨迹与单步消息修改原语（CRYPTO 2005）

## 1. 论文信息与边界声明
- **论文**：Xiaoyun Wang, Yiqun Lisa Yin, Hongbo Yu, *"Finding Collisions in the Full SHA-1"*（CRYPTO 2005，DOI `10.1007/11535218_2`，库内 slug `wang2005sha1`）。
- **复现范围**：复现 SHA-1 压缩函数逐步骤状态轨迹（与 Python `hashlib.sha1` 精确对齐）以及前 16 步直接消息字修改（Basic Message Modification）原语——反解消息字 `W[5]` 以精确强制步骤 5 的状态寄存器 `a` 等于目标值 `0x12345678`。
- **严格边界**：本复现实现了单步消息修改原语与压缩轨迹核验；不包含完整 80 步干扰向量、多步消息修改与实用双块碰撞搜索。

## 2. 论文核心思想
1. **模差分路径 + 有符号比特条件（Signed-Bit Conditions）**：针对 MD4/MD5/SHA-1 等 ARX 哈希压缩函数，同时用模 $2^{32}$ 差分与 XOR 差分（有符号差分）刻画局部碰撞与进位传播，推导出前若干步必须满足的充分比特条件。
2. **消息修改技术（Message Modification）**：前 16 步直接使用原始消息字 $W_0 \dots W_{15}$，攻击者可以按步顺序反解 $W_t$ 直接把状态变量 $a_{t+1}$ 改写成满足所有比特条件的值（将前 16 步原本需要概率猜测的条件变成**概率 1 确定满足**），大幅压低后续 64 步的碰撞复杂度。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch10.py::repro_wang2005_sha1`
- **实测结果**：
  - 调用 `hash_diff.modify_sha1_word(block, step=5, target_a=0x12345678)` 反解出 `word_value = 0xe8d7f5a3`；
  - 用修改后的 64 字节消息块重新运行独立 SHA-1 压缩轨迹，验证步骤 5 输出寄存器 `actual_a == "12345678"`（`direct_message_word = True, verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须先与 `hashlib.sha1` 对齐压缩函数实现**：大端字序、循环左移位数以及四轮非线性函数 `f_t` 与常量 `K_t` 稍有偏差就会导致消息修改后的轨迹无效。
- **步 0–15 与步 16–79 的本质区别**：前 16 步消息字彼此独立，可直接反解单步修改；步 16 之后受消息扩展递推 $W_t = (W_{t-3} \oplus W_{t-8} \oplus W_{t-14} \oplus W_{t-16}) \lll 1$ 约束，需要多步消息修改（Neutral Bits / Boomerang / Auxiliary Paths）。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2005sha1
```
- 实现：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/hash_diff.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_384_wang2005_sha1_moddiff`｜命令：`symagent repro-paper wang2005sha1`
- **严格边界**：核验 SHA-1 官方向量并实时完成第 0 步精确消息修改命中目标 A1；不含完整 80 步扰动向量多步中和碰撞搜索。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `sha1_kat_ok`: `True`
  - `sha1_step0_msg_mod_w0`: `0x2b4a220b`
  - `sha1_step0_hit`: `True`
  - `verified`: `True`
