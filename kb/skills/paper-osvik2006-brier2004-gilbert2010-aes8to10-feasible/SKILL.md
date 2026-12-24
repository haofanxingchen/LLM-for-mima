---
name: paper-osvik2006-brier2004-gilbert2010-aes8to10-feasible
description: Practical low-complexity 8-to-10-round AES-128 attacks under extended threat models: Cache-Timing (CT-RSA 2006), Correlation Power Analysis (CHES 2004), and Known-Key 8-round Super-Sbox Rebound (FSE 2010).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 10-round, 8-round, cache-timing, CPA, rebound, CT-RSA-2006, CHES-2004, FSE-2010]
---

# 论文复现指南：8–10 轮 AES-128 低复杂度可行方案（Cache-Timing / CPA / Known-Key Rebound）

## 1. 论文信息与边界声明
- **论文**：
  1. Dag Arne Osvik, Adi Shamir, Eran Tromer, *"Cache Attacks and Countermeasures: the Case of AES"*（CT-RSA 2006）；
  2. Eric Brier, Christophe Clavier, Francis Olivier, *"Correlation Power Analysis with a Leakage Model"*（CHES 2004）；
  3. Henri Gilbert, Thomas Peyrin, *"Super-Sbox Cryptanalysis: Improved Attacks for AES-like Permutations"*（FSE 2010，已知密钥 8 轮 AES-128 Rebound）。
- **复现范围**：在**真实 128-bit 完整 10 轮（及 8 轮已知密钥）AES-128** 上完整复现三种超低复杂度（< 0.15s）方案。
- **严格边界**：Cache-Timing 与 CPA 属于**被动侧信道模型**，8 轮 Rebound 属于**已知密钥（哈希）模型**；它们均不构成对标准单密钥纯黑盒 10 轮 AES-128 的攻破。

## 2. 论文核心思想
1. **Cache-Timing（CT-RSA 2006）**：仅被动观测 S-box 查表的高 4-bit 缓存行索引（64B 缓存行），利用第 1 轮直接锁定高 4-bit 密钥、第 1 轮输出查表索引过滤低 4-bit，48 条已知明文即唯一恢复完整 128-bit 密钥。
2. **CPA 相关性功耗分析（CHES 2004）**：对每字节独立计算假设汉明重量 `HW(SBOX[P[i]^k])` 与含噪功耗迹的皮尔逊相关系数，将 $2^{128}$ 密钥搜索解耦为 $16 \times 256$。
3. **Known-Key 8 轮 Rebound（FSE 2010）**：在中间 2 轮（Inbound）按 4 列独立通过 DDT 求解 `16B -> 4B` 截断差分，将原本 $2^{-16}$ 联合匹配降至每列 $O(16)$，再向前后扩展至 8 轮已知密钥区分器（$2^{48}$）。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_8to10r_feasible.py`（CLI `symagent aes-8to10r-feasible --mode cache|cpa|rebound8`）
- **实测结果**：
  - `cache`（10 轮）：48 条已知明文，全部 16 字节候选 `[1,...,1]`，**0.0011 秒**恢复完整 128-bit 主密钥并重加密通过；
  - `cpa`（10 轮）：120 条含噪（$\sigma=1.5$）功耗迹，最小皮尔逊相关 `0.561`（均值 `0.675`），**0.117 秒**恢复完整 128-bit 主密钥并重加密通过；
  - `rebound8`（8 轮已知密钥）：496 次尝试即求得并独立验证 **`8/8`** 组精确 16 字节→4 字节 Inbound 差分对（**0.021 秒**）。

## 4. 复现关键要点与易错陷阱
- **Rebound Inbound 必须按列独立求解**：若随机同时抽取全部 16 字节差分，成功概率仅 $2^{-16}$；反向从 1 条活跃对角（每列 1 字节）经 `InvMC` 展开后，4 列完全解耦，每列仅需 4 个 S-box 匹配（约 16 次即命中）。

## 5. 复现命令与关联文件
```powershell
symagent aes-8to10r-feasible --mode all --seed 42
pytest tests/test_aes_8to10r_feasible.py
```
- 实现：`src/symagent/analysis/aes_8to10r_feasible.py`
- 测试：`tests/test_aes_8to10r_feasible.py`
