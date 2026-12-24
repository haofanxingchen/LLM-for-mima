---
name: paper-aes-blackbox-frontier-sr5-and-10r-proof
description: Black-box AES frontier playbook covering formal CP-SAT 10-round wide-trail optimality proof (OPTIMAL=55 in 0.1s) and 100% black-box 5-round CPA integral key recovery on Small-Scale AES SR(5,4,4,4).
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, wide-trail, CP-SAT, Small-Scale-AES, integral, FSE-2005]
---

# 黑盒 AES 前沿复现指南：10 轮 Wide-Trail 最优性证明（OPTIMAL=55）与 SR(5,4,4,4) 100% 黑盒 5 轮 CPA 全密钥恢复

## 1. 论文信息与边界声明
- **论文**：
  1. Joan Daemen, Vincent Rijmen, *The Design of Rijndael*（10 轮宽轨迹下界）；
  2. Niels Ferguson 等（FSE 2000）5 轮积分攻击与 Carlos Cid, Sean Murphy, Matthew Robshaw, *"Small Scale Variants of the AES"*（FSE 2005，`SR(r, 4, 4, 4)`）。
- **复现范围**：
  1. **完整 10 轮 AES-128 宽轨迹形式化最优证明**：将平台此前 30 秒超时的 `feasible 55` 升级为 **0.1 秒内形式化证明 `status = OPTIMAL, active_sboxes = 55`**（单特征差分/线性界 $\le 2^{-330}$）；
  2. **100% 黑盒 5 轮 CPA 全密钥恢复（`SR(5, 4, 4, 4)` 64-bit 小规模 AES）**：单对角 $2^{16}=65,536$ 选择明文，直接恢复完整 64-bit 主密钥并经独立 5 轮重加密复核。
- **严格边界**：10 轮 `OPTIMAL=55` 是防御性结构下界证明（进一步说明标准单密钥黑盒 10 轮 AES-128 无法靠单特征差分/线性攻破）；`SR(5,4,4,4)` 是 4-bit 半字节缩放 AES 的真实 5 轮黑盒 CPA 密钥恢复，同等 5 轮积分攻击迁移到完整 128-bit AES-128 需 $2^{32}$ 选择明文。

## 2. 论文核心思想
1. **带已证子窗口割平面的 10 轮 CP-SAT 最优性证明**：先由 CP-SAT 独立证明 2 轮 $\ge 5$ 与 4 轮 $\ge 25$ 两条子窗口下界引理，再将其作为合法割平面注入 10 轮全局模型，立即把下界收紧至 $25 + 25 + 5 = 55$，与实搜到的 55 活跃轨迹（轮分布 `[1,4,16,4,1,4,16,4,1,4]`）上下界重合，瞬间证毕 `OPTIMAL = 55`。
2. **从 4 轮单字节到 5 轮单对角的黑盒积分扩展**：单字节 $\Lambda$-set 仅能穿透 3 完整轮，而单对角 $\Lambda$-set（4 字节全遍历）经第 1 轮后形成 1 列全遍历、经第 4 完整轮后全部 16 单元仍严格平衡，从而可对第 5 轮（无 MixColumns）16 个子密钥单元逐一独立黑盒过滤恢复完整主密钥。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_frontier.py`（CLI 入口 `symagent aes-blackbox-frontier`）
- **实测结果**：
  - `optimal10`：**`status = optimal`**、**`proven_optimal_active_sboxes = 55`**、轮活跃分布 `[1,4,16,4,1,4,16,4,1,4]`、`single_trail_dp_upper_bound_log2 = -330`，耗时 **0.096 秒**；
  - `sr5`（`SR(5,4,4,4)` 100% 黑盒 CPA）：4 完整轮 1 对角 16/16 半字节平衡；仅用 **1 组（65,536）选择明文** 即锁定 $K_5$ 全部 16 个半字节（候选数全为 `[1,1,...,1]`），反推恢复完整 64-bit 主密钥 `30877432d1026706` 并独立重加密通过（耗时约 14.6 秒）；
  - `yoyo5`（真实 128-bit AES-128）：2 完整轮列交换精确保持 `64/64`，5 轮单交换自然归零概率降至约 $2^{-31}$。

## 4. 复现关键要点与易错陷阱
- **必须先由求解器独立证明子窗口引理**：2 轮 $\ge 5$ 与 4 轮 $\ge 25$ 均在同一函数内先经 CP-SAT 证为 `optimal`，再作为合法割平面写入 10 轮模型，避免循环论证。
- **使用奇偶计数表压缩 5 轮积分密钥过滤复杂度**：在 65,536 个密文上维护 `16 × 16` 奇偶频次表后，逐半字节密钥过滤降至 $O(16 \times 16)$ 瞬时完成。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode all --trials 512 --seed 42
pytest tests/test_aes_blackbox_frontier.py
```
- 实现：`src/symagent/analysis/aes_blackbox_frontier.py`
- 测试：`tests/test_aes_blackbox_frontier.py`
