---
name: paper-aes-hybrid-partial-sums-and-boomerang-barrier
description: Hybrid pure black-box AES cryptanalysis — 6-round Partial-Sums Integral + AES Key-Schedule Cross-Column Coupling (-33.3% chosen plaintexts on SR(6,4,4,4)), formal CP-SAT Boomerang/Sandwich 6r-10r barrier proof on real AES-128, and 1r-10r black-box phase-transition sweep.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, hybrid-attack, partial-sums, key-schedule, boomerang, sandwich, CP-SAT]
---

# 混合算法纯黑盒 AES 探索指南：Partial-Sums+密钥扩展耦合降数据（-33.3%）与 Boomerang/Sandwich 6–10 轮形式化边界

## 1. 研究目标与科学边界
- **核心思路**：测试将不同密码分析技术进行**混合组合**能否进一步推进纯黑盒 AES 边界：
  1. **混合增益（6 轮纯黑盒）**：将 Ferguson 等（FSE 2000）的 6 轮 Partial-Sums 积分攻击与 **AES 密钥扩展跨列一致性（$K'_5 = \text{InvMC}(K_5(K_6))$）** 耦合，在 `SR(6,4,4,4)` 上仅用 **4 组 $\Lambda$-set（262,144 CP）** 即可唯一恢复完整 64-bit 主密钥，较独立列过滤（6 组 / 393,216 CP）**降低 33.3% 数据复杂度**；
  2. **混合上限证明（6–10 轮真实 128-bit AES-128）**：用 CP-SAT 形式化检验 Differential + BCT/Boomerang Sandwich（$R = r_0 + r_m + r_1$）在 6–10 轮单密钥 AES-128 上的最优概率上界，证毕从第 7 轮起严格低于 $2^{-128}$（7 轮 $\le 2^{-173.4}$，8 轮 $\le 2^{-221.4}$，10 轮 $\le 2^{-425.4}$）；
  3. **1–10 轮真实 128-bit AES-128 黑盒相变扫描**：实测 1 字节积分平衡与 1-bit SAC 雪崩在 1–10 轮的精确相变。
- **严格边界**：混合算法在 6 轮黑盒上实现了真实的 33.3% 数据削减，但对标准单密钥纯黑盒 8–10 轮 AES-128，形式化证明确认组合 Differential/Boomerang 仍无法突破 $2^{-128}$ 壁垒。

## 2. 平台复现与实测要点
- **实现模块**：`src/symagent/analysis/aes_128_hybrid_blackbox.py`（CLI `symagent aes-hybrid-blackbox --mode all`）
- **关键机制**：
  - 4 组 $\Lambda$-set 后 4 列各剩余约 7–20 个 `(K6_col, K5'_row0)` 候选（笛卡尔积约 $1.4 \times 10^4$）；通过 $K_6 \to K_5 \to \text{InvMC}(K_5)$ 施加 16-bit 跨列密钥扩展约束，在毫秒级内直接压至 1 个唯一候选，省去第 5、6 组 131,072 次黑盒查询。

## 3. 复现命令与关联文件
```powershell
symagent aes-hybrid-blackbox --mode all --seed 42
pytest tests/test_aes_128_hybrid_blackbox.py
```
- 实现：`src/symagent/analysis/aes_128_hybrid_blackbox.py`
- 测试：`tests/test_aes_128_hybrid_blackbox.py`
