---
name: paper-eprint-2024-1508-aes-key-collision
description: "Paper reproduction playbook for Key Collisions on AES and Its Applications (2024, eprint-2024-1508-aes-rebound-key-collision): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, rebound, Super-Sbox, wide-trail, LED, MDS, eprint-2024-1508-aes-rebound-key-collision]
---

# 论文复现指南：AES 宽轨迹下界与 Super-Sbox Rebound 入站求解（2024）

## 1. 论文信息与边界声明
- **论文**：Kodai Taiyama, Kosei Sakamoto, Ryoma Ito, Kazuma Taka, Takanori Isobe, *"Key Collisions on AES and Its Applications"*（ePrint 2024/1508, 2024；分类 `1.2-I`；库内 slug `eprint-2024-1508-aes-rebound-key-collision`）。
- **原始链接**：https://eprint.iacr.org/2024/1508
- **严格边界**：验证 AES 4 轮宽轨迹下界（25 活跃 S 盒）并在 4-nibble MDS 列（LED）上运行真实 2 轮 Super-Sbox Rebound 入站求解与前向验证；非完整 128-bit AES 密钥碰撞。

## 2. 核心方法与建模要点
- **核心机制**：AES 风格 SPN 的碰撞/密钥碰撞（Rebound Attack）将路径拆分为入站（inbound）与出站（outbound）。入站阶段合并连续两轮 `SB -> MC -> AddKey -> SB` 为 Super-Sbox，通过匹配中层差分 $u = \text{MC}(y)$ 并利用中间轮密钥自由度确定性构造海量满足差分对。
- **复现步骤**：(1) 用 `aes_active.search(rounds=4)` 在 CP-SAT 证明 AES 4 轮最小活跃字节数严格等于宽轨迹定理界 **25**；(2) 用 `advanced_primitives.solve_super_sbox_inbound('led')` 在 4-nibble MDS 列上执行真实 2 轮 Super-Sbox Rebound 入站求解，得到自由度 $2^{21.0}$ 与固定零密钥下的 **32 对**具体精确解，全部经前向评估验证。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.137s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-1508-aes-rebound-key-collision`
- **aes_4r_min_active_sboxes**：`25`
- **aes_4r_verified**：`True`
- **super_sbox_led_paths**：`1`
- **super_sbox_led_dof_log2**：`21.0`
- **super_sbox_led_fixed0**：`32`

## 4. 易错陷阱与方法边界
- 入站求出的自由度需同时满足跨列键编排一致性，不可将单列独立自由度简单相乘而不检查密钥编排冲突。
- 4-nibble（16-bit）MDS Super-Sbox 完整复现了算法机制，但 8-bit 字节级 AES Super-Sbox 完整表规模为 $2^{32}$，需采用分治查表。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-1508-aes-rebound-key-collision --json`
- [aes_active.py](file:///d:/毕设相关/symagent/src/symagent/analysis/aes_active.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
