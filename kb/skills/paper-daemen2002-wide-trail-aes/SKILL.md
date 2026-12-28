---
name: paper-daemen2002-wide-trail-aes
description: Paper reproduction playbook for Daemen & Rijmen (2002, daemen2002rijndael) The Design of Rijndael - AES wide-trail minimum active S-box bounds (1, 5, 9, 25) and FIPS-197 KAT verification.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, Rijndael, wide-trail, MDS, design, daemen2002rijndael]
---

# 论文复现指南：Rijndael 宽轨迹设计策略（Wide Trail Strategy，2002）

## 1. 论文信息与边界声明
- **论文/专著**：Joan Daemen, Vincent Rijmen, *"The Design of Rijndael: AES — The Advanced Encryption Standard"*（Springer 2002，DOI `10.1007/978-3-662-04722-4`，库内 slug `daemen2002rijndael`）。
- **复现范围**：通过 CP-SAT 活跃字节模型精确复现 AES 1–4 轮最小活跃 S 盒下界（`1, 5, 9, 25`），并用 FIPS-197 Appendix C.1 官方测试向量核验 AES-128 参考实现。
- **严格边界**：宽轨迹下界是**单条差分/线性特征的活跃 S 盒个数下界**，不直接等于多路径聚合（differential/linear hull）或截断/积分/MITM 攻击的完整安全证明。

## 2. 论文核心思想
1. **宽轨迹策略（Wide Trail Strategy）**：不依赖极大或极复杂的 S 盒，而是把设计重心放在**强扩散线性层（ShiftRows + 分支数 5 的 MDS MixColumns）**与高非线性、差分均匀度 4 的 8-bit S 盒的解耦组合上。
2. **4 轮 25 个活跃 S 盒定理**：由于 MixColumns 的分支数 $B = 5$，任意非零 2 轮特征至少激活 5 个 S 盒；叠加 ShiftRows 把单列分散到 4 列后，任意非零 4 轮差分/线性特征至少激活 **$5 \times 5 = 25$ 个 S 盒**。
3. **单特征概率界**：AES S 盒最大差分概率 $2^{-6}$、最大线性相关性 $2^{-3}$，故 4 轮单条差分特征概率 $\le 2^{-150}$、线性相关性平方 $\le 2^{-150}$，远低于 $2^{-128}$。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch11.py::repro_daemen2002_rijndael`
- **实测结果**：
  - `aes_active.search(r)`（`r = 1, 2, 3, 4`）求得精确最优下界 `{"1r": 1, "2r": 5, "3r": 9, "4r": 25}`；
  - FIPS-197 Appendix C.1 测试向量 `AesCipher(0001..0f).encrypt_block(0011..ff) == 69c4e0d86a7b0430d8cdb78070b4c55a` 精确通过（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **活跃 S 盒下界 ≠ 精确差分概率**：将 `active_sboxes = 25` 乘以 `-6` 得到 `-150` 是概率上界（松弛界），实际存在字节差分相容性约束，真实最优单特征概率只会更低（或相同）。
- **宽轨迹无法防御结构性攻击**：宽轨迹主要防单特征差分/线性，但 4 轮 AES 仍可被 Square 积分恢复主密钥、5 轮可被 retracing boomerang 恢复主密钥，说明密码设计必须做多方法联合评估。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen2002rijndael
```
- 实现：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/aes_active.py`、`src/symagent/ciphers/aes.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_402_daemen2002_rijndael`｜命令：`symagent repro-paper daemen2002rijndael`
- **严格边界**：精确核验 Rijndael/AES 4 轮宽轨迹最小活跃 S 盒（25）、FIPS-197 官方向量与 SubBytes DU=4/deg=7。
- **实测耗时**：`0.032s`
- **实测指标**：
  - `aes_4r_wide_trail_active_sboxes`: `25`
  - `aes128_kat_ok`: `True`
  - `aes_sbox_du`: `4`
  - `aes_sbox_deg`: `7`
  - `verified`: `True`
