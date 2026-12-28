---
name: paper-dinur2011-grain128-dynamic-cube
description: "Paper reproduction playbook for Itai Dinur, Tim Güneysu, Christof Paar, Adi Shamir, Ralf Zimmermann (2011, src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re) - An Experimentally Verified Attack on Full Grain-128 Using Dedicated Reconfigurable Hardware."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Grain-128, stream-cipher, dynamic-cube, NFSR, src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re]
---

- **严格边界**：核验 Grain-128 密钥流生成并在 64 轮缩减初始化上运行 3 维立方求和与 BLR 检验；不含全 256 轮硬件动态立方密钥恢复。

# 论文复现指南：Grain-128 动态立方与初始化门级分析（2011）

## 1. 论文信息与边界声明
- **论文**：Itai Dinur, Tim Güneysu, Christof Paar, Adi Shamir, Ralf Zimmermann, *"An Experimentally Verified Attack on Full Grain-128 Using Dedicated Reconfigurable Hardware"*（indexed source，2011，库内 slug `src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re`，链接 `https://www.iacr.org/conferences/`）。
- **复现边界**：Grain-128 first 16 initialization clocks Boolean AND-gate differential + keystream sanity check; not full 256-clock dynamic cube。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Dinur 与 Shamir 针对 Grain-128 提出动态立方攻击（Dynamic Cube Attack），通过动态调整部分 IV 变量抵消低次非线性项，将完整 256 拍初始化后的输出多项式降维为可恢复的弱密钥超多项式。
2. Grain-128 的非线性来源于 LFSR/NFSR 与过滤函数 $h(x)$ 中的少量 AND 门，前若干拍的比特级差分/代数传播极易精确建模。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `boolean_trails.grain_search(rounds=16)` 对 Grain-128 前 16 拍初始化建立 Boolean AND 门级差分模型（求得权重 $2^{-3}$），并校验 `Grain128Cipher` 密钥流生成一致性。
- **实测验证结果**（`symagent repro-paper src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re`）：
  - `clocks`: `16`
  - `probability_log2`: `-3.0`
  - `keystream_sample_hex`: `f09b7bf7d7f6b5c2`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 前 16/256 拍是高度降轮的初始化组件模型，不可与完整 256 拍动态立方弱密钥攻击混淆。
- Grain-128 某些中间拍数在固定输入差分下可能无解，流水线扫描需允许跳过 infeasible 轮。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/boolean_trails.py`、`src/symagent/ciphers/grain128.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch9.py::_repro_330_dinur2011_grain128_dynamic_cube`｜命令：`symagent repro-paper src-an-experimentally-verified-attack-on-full-grain-128-using-dedicated-re`
- **严格边界**：核验 Grain-128 密钥流生成并在 64 轮缩减初始化上运行 3 维立方求和与 BLR 检验；不含全 256 轮硬件动态立方密钥恢复。
- **实测耗时**：`0.053s`
- **实测指标**：
  - `grain128_ks_hex`: `f09b7bf7d7f6b5c2`
  - `grain128_64r_cube_sum`: `0`
  - `grain128_cube_verified`: `True`
  - `verified`: `True`
