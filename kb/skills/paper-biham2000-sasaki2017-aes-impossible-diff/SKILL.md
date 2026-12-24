---
name: paper-biham2000-sasaki2017-aes-impossible-diff
description: Formal CP-SAT proof of AES-128 4-round Impossible Differential barrier (Sasaki-Todo EUROCRYPT 2017) and 100% black-box 5-round Impossible Differential full master-key recovery on SR(5,4,4,4) (Biham-Keller 2000 / Cheon et al. FSE 2001).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, impossible-differential, CP-SAT, EUROCRYPT-2017, FSE-2001]
---

# 论文复现指南：AES 不可能差分 4 轮边界形式化证明与 5 轮纯黑盒全密钥恢复

## 1. 论文信息与边界声明
- **论文**：
  1. Eli Biham, Nathan Keller, *"Cryptanalysis of Reduced Variants of Rijndael"*（2000，4 轮 AES 不可能差分）；
  2. Jung Hee Cheon 等（FSE 2001，AES 不可能差分密钥恢复）；
  3. Yu Sasaki, Yosuke Todo, *"New Impossible Differential Search Tool from Design and Cryptanalysis Aspects"*（EUROCRYPT 2017，MILP/CP-SAT 自动判定不可能差分边界）。
- **复现范围**：
  1. **完整 128-bit AES-128 字节级截断不可能差分 CP-SAT 形式化边界证明**：0.028 秒内证毕 4 轮（1 活跃字节 → 1 零逆对角）严格 `INFEASIBLE`，而 5 轮 `FEASIBLE`（给出显式截断轨迹 `[1, 4, 16, 12, 3, 3]`）；
  2. **4 轮不可能差分实证**：真实 128-bit AES-128 零命中，`SR(4,4,4,4)` 在 245,760 对上 **`0` 命中**（随机期望 `15.0`），5 轮对照组精确命中 `15` 次；
  3. **100% 纯黑盒 5 轮不可能差分全主密钥恢复（`SR(5,4,4,4)`）**：零内部状态泄露，通过 DDT+InvMC 直接淘汰不可能密钥候选，恢复全部 64-bit 主密钥 `K0`。
- **严格边界**：完整 128-bit AES-128 上不可能差分最优可达 7 轮（约 $2^{105}$ 数据/时间）；标准单密钥黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
1. **4 轮不可能差分矛盾**：正向 2 轮（1 活跃单元 → R1 MC 1 列 → R2 MC 全部 16 单元非零）与反向 2 轮（R4 无 MC 1 零逆对角 → R3 InvMC 1 零列 → R3 InvSR 后 R2 输出存在 1 整条零对角）在 R2 输出处产生必然矛盾。
2. **基于 DDT 的 $O(60)$ 反向淘汰**：在 5 轮攻击中，对每个在任意逆对角碰撞的明文对 $(P_1, P_2)$，枚举 R1 输出的 60 种单活跃半字节差分，经 `InvMC` 反推目标 S-box 输出差分后直接查 DDT 解出对应的错误 $K_0$ 对角候选并淘汰，无需暴力遍历 65,536 个密钥。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_id.py`（CLI 入口 `symagent aes-blackbox-frontier --mode id-barrier|id5`）
- **实测结果**：
  - `id-barrier`：CP-SAT 0.028s 证毕 4 轮 `INFEASIBLE` / 5 轮 `FEASIBLE ([1,4,16,12,3,3])`；实证 `SR(4,4,4,4)` `0/245,760` vs `SR(5,4,4,4)` `15/245,760`（随机期望 `15.0`）；
  - `id5`：4 条对角各 1 组 $2^{16}$ 明文（共 262,144 CP），分别用 9,011 / 8,487 / 11,536 / 9,644 个碰撞对将每条对角 65,536 候选淘汰至 **`1` 个唯一真密钥**，恢复完整 64-bit 主密钥 `30877432d1026706` 并独立重加密验证通过（耗时 **3.24 秒**）。

## 4. 复现关键要点与易错陷阱
- **必须过滤非全活跃输入对**：要使 R1 `MixColumns` 输出仅 1 个活跃半字节（分支数 5），其输入 4 个半字节必须全部非零（`dx0 && dx1 && dx2 && dx3`），跳过含零差分的明文对可避免无效枚举。
- **直接恢复 $K_0$ 无需反推密钥扩展**：因为是在顶部扩展 1 轮，淘汰剩余的唯一候选直接就是主密钥 $K_0$ 的 4 条对角。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode id-barrier
symagent aes-blackbox-frontier --mode id5 --seed 42
pytest tests/test_aes_blackbox_id.py
```
- 实现：`src/symagent/analysis/aes_blackbox_id.py`
- 测试：`tests/test_aes_blackbox_id.py`
