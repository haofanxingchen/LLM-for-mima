---
name: paper-retracing-boomerang-aes5
description: Paper reproduction playbook for Dunkelman-Keller-Ronen-Shamir (EUROCRYPT 2020 / J. Cryptol. 2024, ePrint 2019/1154) 5-round AES-128 retracing boomerang / yoyo full key recovery.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, context_read, finish
tags: [paper-reproduction, AES, retracing-boomerang, yoyo, key-recovery, eprint-2019-1154]
---

# 论文复现指南：5 轮 AES-128 Retracing Boomerang / Yoyo 全密钥恢复

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Nathan Keller, Eyal Ronen, Adi Shamir, *"The Retracing Boomerang Attack"*（EUROCRYPT 2020 / J. Cryptol. 2024，`eprint-2019-1154`）。
- **目标对象**：标准 5 轮 AES-128（初始 AddRoundKey + 4 个完整轮 + 末轮无 MixColumns）。
- **严格边界**：仅覆盖 **5/10 轮**，依赖 **ACC（自适应选择明文/密文）** 模型；属于公开基线复现，**不是**完整 10 轮黑盒 AES 破解，也不可外推为 6–10 轮实用攻击。

## 2. 论文核心思想
1. **Retracing Boomerang / 1.5 轮 Super-S-box 抵消**：传统回旋镖要求上下两半特征独立碰撞；Retracing Boomerang 通过在密文侧对 shifted-column 字节 `(0, 7, 10, 13)` 做 yoyo / mixture 交换，强迫返回路径沿原轨迹“回溯”，从而显著提升有效过滤概率。
2. **Friend Pairs（伴侣对）机制**：构造基础明文对 `(P1, P2)`（字节 5 固定差分 `0x01`，字节 0 不同，其余相同），并附带只改变字节 1 的 friend pairs，使得一组结构内可共享第一轮与中间层约束。
3. **DDT + MITM 单列密钥恢复**：筛选解密后字节 10 或 15 差分为 0 的 friend pair，借助 AES S 盒输入差分 `0x01` 的 DDT 行由 `k0` 推导 `k5` 候选，再利用 MITM 方程消去字节 10 / 15 耦合项，解出 `(k0, k5, k10, k15)`，并用额外 friend pairs 过滤到唯一候选。
4. **列旋转对称性恢复全部 16 字节主密钥**：AES 轮函数与列旋转可交换（同步旋转轮密钥），通过对 5 轮 oracle 包装 `π_s^{-1} ∘ E_K ∘ π_s`（`s = 0, 1, 2, 3`），依次恢复 4 个 inverse-shifted columns，合并即得全部 16 字节主密钥（AES-128 初始白化密钥 = 主密钥）。

## 3. 平台复现思路
- **核心模块**：`src/symagent/analysis/aes_retracing_boomerang.py`
  1. **专用快速 5 轮 AES**：用 T-table/查表混合实现约 21µs/block 的纯 Python 5 轮加解密，并先与 `ciphers/aes.py` 参考实现做随机明文/密钥交叉核对，防止实现偏差。
  2. **列旋转封装 `_RoundOracle`**：将四列攻击统一复用到同一套单列求解器上，降低代码重复与出错面。
  3. **分阶段过滤流水线**：`base pair 生成 → mixture swap 解密过滤 → DDT 行查表 → MITM 方程消元 → 额外 friend pairs 剪枝 → 4 列合并`。
  4. **独立复核 `verify_attack`**：用恢复出的 16 字节主密钥在独立 5 轮参考模型上重加密验证，并接入第 14 类声明契约 `reduced-round-key-recovery`。

## 4. 复现关键要点与易错陷阱
- **末轮约定必须严格对齐**：标准 5 轮 AES 末轮无 MixColumns；若误加 MixColumns，mixture swap 的 shifted-column 索引 `(0, 7, 10, 13)` 会全部错位。
- **字节序与 ShiftRows 索引**：AES 状态按列主序（column-major）编号，inverse-shifted column `(0, 5, 10, 15)` 与密文侧 shifted column `(0, 7, 10, 13)` 务必用单元测试锁定。
- **随机种子与样本上限**：`max_base_pairs=512, max_friend_pairs=256` 下纯 Python 约 11–12 秒可稳定恢复唯一 16 字节主密钥；实测数据/时间/内存对应论文 ACC 模型 `2^15 / 2^16.5 / 2^9`。
- **契约与边界检查**：所有实验报告必须标注 `5/10 rounds`、`within_benchmark`、`ACC model`，禁止使用“突破 AES / 首次发现”等越界表述。

## 5. 复现命令与关联文件
```powershell
symagent aes-attack --mode retracing --rounds 5 --seed 42 --key 000102030405060708090a0b0c0d0e0f --record --json
symagent experiment-reproduce 134
symagent contract-check 134 --record
```
- 实现：`src/symagent/analysis/aes_retracing_boomerang.py`
- 测试：`tests/test_aes_retracing_boomerang.py`
- 记录与报告：`docs/aes-5-round-retracing-boomerang.md`、`kb/literature/aes-retracing.yaml`、`kb/benchmarks/aes-retracing.yaml`
