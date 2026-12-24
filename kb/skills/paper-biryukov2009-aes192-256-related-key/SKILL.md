---
name: paper-biryukov2009-aes192-256-related-key
description: Related-Key 9-10 round AES-192 & AES-256 cryptanalysis reproduction (Biryukov-Khovratovich ASIACRYPT 2009; Biryukov-Khovratovich-Nikolic CRYPTO 2009) with NIST FIPS-197 verified ciphers, empirical local-collision differentials, and CP-SAT related-key active S-box proofs.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES-192, AES-256, related-key, local-collision, CP-SAT, ASIACRYPT-2009, CRYPTO-2009]
---

# 论文复现指南：相关密钥 9–10 轮 AES-192 / AES-256 密码分析（ASIACRYPT 2009 / CRYPTO 2009）

## 1. 论文信息与边界声明
- **论文**：
  1. Alex Biryukov, Dmitry Khovratovich, *"Related-Key Cryptanalysis of the Full AES-192 and AES-256"*（ASIACRYPT 2009）；
  2. Alex Biryukov, Dmitry Khovratovich, Ivica Nikolić, *"Distinguisher and Related-Key Attack on the Full AES-256"*（CRYPTO 2009）。
- **复现范围**：
  1. 完整实现并校验 **NIST FIPS-197 Appendix C.2（AES-192 12 轮）与 C.3（AES-256 14 轮）官方测试向量**；
  2. 在真实 FIPS-197 AES-256 与 AES-192 上实证验证 **Local-Collision 相关密钥稀疏差分传播**（`64/64` 确定性命中 vs 单密钥全扩散对照）；
  3. 用 OR-Tools CP-SAT 联合建模状态与密钥扩展，直接求解 **9 轮与 10 轮相关密钥 AES-192 / AES-256 的最小活跃 S-box**，与单密钥 10 轮 AES-128（`OPTIMAL = 55`）形成鲜明量化对比。
- **严格边界**：本攻击依赖**相关密钥模型**（攻击者可查询具有特定差分 $\Delta K$ 的多个相关密钥，仅适用于 AES-192/256 的较慢密钥扩散），不适用于标准单密钥 AES-128。

## 2. 论文核心思想
- AES-256（$N_k=8$）与 AES-192（$N_k=6$）的密钥扩展非线性频率显著低于 AES-128（$N_k=4$）：AES-256 前两轮子密钥 $K_0, K_1$ 直接取自 256-bit 主密钥，且每 4 字仅出现一次 `SubWord`。
- 令 $\Delta K_0 = e_{12}, \Delta K_1 = 0, \Delta P = e_{12}$，第 0 轮异或完全抵消，前 2 完整轮实现零活跃 S-box 传播，第 2 轮仅注入 1 字节差分，从而构筑局部碰撞链并支撑 9 轮 AES-256（$2^{39}$）、完整 14 轮 AES-256（$2^{99.5}$）及完整 12 轮 AES-192（$2^{176}$）相关密钥攻击。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_rk_192_256.py`（CLI `symagent aes-rk-192-256`）
- **验证要点**：
  - FIPS-197 官方向量：`AES-192 12r` 与 `AES-256 14r` 100% 精确一致；
  - 真实 AES-256 相关密钥局部碰撞：2 完整轮 1 字节差分 **`64/64`**、3 轮无 MC $\le 4$ 字节差分 **`64/64`**（单密钥对照 `64/64` $\ge 12$ 字节）；真实 AES-192 1 轮零差分且 2 完整轮仅 3 字节差分 **`64/64`**；
  - CP-SAT 9 轮 & 10 轮相关密钥活跃 S-box 显著低于单密钥 10 轮 AES-128 的 `OPTIMAL = 55`。

## 4. 复现命令与关联文件
```powershell
symagent aes-rk-192-256 --timeout 15 --seed 42
pytest tests/test_aes_ablation_and_rk.py -k rk
```
- 实现：`src/symagent/analysis/aes_rk_192_256.py`
- 测试：`tests/test_aes_ablation_and_rk.py`
