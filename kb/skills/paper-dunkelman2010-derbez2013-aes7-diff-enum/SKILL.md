---
name: paper-dunkelman2010-derbez2013-aes7-diff-enum
description: Empirical verification of 7-round AES-128 DS-MITM Differential Enumeration DDT compression (Dunkelman-Keller-Shamir ASIACRYPT 2010; Derbez-Fouque-Jean EUROCRYPT 2013) on real 128-bit AES-128 states.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, DS-MITM, differential-enumeration, ASIACRYPT-2010, EUROCRYPT-2013, 7-round]
---

# 论文复现指南：7 轮 AES-128 DS-MITM 差分枚举压缩定理实证（ASIACRYPT 2010 / EUROCRYPT 2013）

## 1. 论文信息与边界声明
- **论文**：
  1. Orr Dunkelman, Nathan Keller, Adi Shamir, *"Improved Single-Key Attacks on 8-Round AES-192 and 9-Round AES-256"*（ASIACRYPT 2010，Differential Enumeration）；
  2. Patrick Derbez, Pierre-Alain Fouque, Jérémy Jean, *"Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting"*（EUROCRYPT 2013，Key-Dependent Sieve，7 轮 AES-128 最优单密钥黑盒攻击 $2^{97}$ CP / $2^{92.4}$ 时间 / $2^{80}$ 存储）。
- **复现范围**：在真实 128-bit AES-128（真实 S-box + 真实 MDS MixColumns）上实证检验第 4 轮全状态（16 字节 = 128 bit）经差分枚举 + DDT 求解后的精确压缩率与恢复正确性。
- **严格边界**：该压缩定理将 4 轮 DS 参数从 25 字节（200 bit）降至 16 字节（128 bit）并经密钥筛进一步降至 10 字节（80 bit），使 7 轮单密钥 AES-128 在理论上低于 $2^{128}$；但在 8 轮及以上 AES-128 遭遇 128-bit 密钥熵壁垒，标准单密钥黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
- 若明文对遵循 4 轮截断差分 `1 -> 4 -> 16 -> 4 -> 1`，则进入第 4 轮 SubBytes 的 16 字节输入差分完全由第 3 轮的 4 字节列差分经 `ShiftRows + MixColumns` 线性决定，而第 4 轮 SubBytes 的 16 字节输出差分完全由第 4 轮输出的 4 字节列差分经 `InvMC + InvSR` 线性决定。
- 由此，第 4 轮 16 个 S-box 的输入/输出差分全部已知，查 AES-128 DDT 每字节平均仅约 2 个解（1 bit 局部歧义），将原本 128-bit 的全状态压缩至约 $64 + 16.2 = 80.2$ bit。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_7r_diff_enum.py`（CLI 入口 `symagent aes-blackbox-frontier --mode diff-enum`）
- **实测结果（0.016 秒，256 组随机真实 AES-128 状态）**：
  - 真实 16 字节状态落入 DDT 解集比例：**`256/256`（100%）**；
  - 16 字节 DDT 局部歧义度：平均 **`16.23` bit**（最小 `16.0` bit，最大 `19.0` bit）；
  - 第 4 轮有效压缩后表示：从 `128` bit 降至 **`80.23` bit**，与理论界高度吻合。

## 4. 复现关键要点与易错陷阱
- **必须校验 MDS 全扩散**：第 3 轮 1 列 4 个非零字节经 `ShiftRows + MixColumns` 后，第 4 轮 16 字节输入差分必须全部非零，才能保证全部 16 个 S-box 均具备有效 DDT 约束。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode diff-enum --seed 42
pytest tests/test_aes_blackbox_exchange_and_7r.py -k differential_enumeration
```
- 实现：`src/symagent/analysis/aes_7r_diff_enum.py`
- 测试：`tests/test_aes_blackbox_exchange_and_7r.py`
