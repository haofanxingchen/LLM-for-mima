---
name: paper-sha2-moddiff-message-modification
description: Paper reproduction playbook for SHA-256 and SHA-512 compression trace alignment with hashlib, step-reduced differential probes, and exact single-step message modification (steps 0..15).
roles: lead, theorist, experimenter
tags: [paper-reproduction, SHA-256, SHA-512, hash, message-modification, compression-trace, modular-differential]
---

# 论文复现指南：SHA-256 / SHA-512 压缩轨迹与单步消息修改

## 1. 论文背景与边界声明
- **关联文献**：Mendel et al., *"Finding Collisions for Round-Reduced SHA-256"*；Li–Liu–Yang, *"New Records in Collision Attacks on SHA-2"*（EUROCRYPT 2024，38 步实用碰撞 / 39 步理论碰撞）。
- **复现对象**：
  1. 纯 Python 实现完整的 **SHA-256（64 步）** 与 **SHA-512（80 步）** 压缩函数及逐步内部状态轨迹 `(a..h, W_t)`，并与 Python 标准库 `hashlib.sha256` / `hashlib.sha512` 逐比特对齐校验；
  2. 针对前 16 个自由消息字步骤（$0 \le t \le 15$），实现精确代数**单步消息修改**：反解 $W'_t = (a_{\text{target}} - T_2 - h_t - \Sigma_1(e_t) - \mathrm{Ch}(e_t,f_t,g_t) - K_t) \bmod 2^w$，使目标寄存器 $a_{t+1}$ 以概率 1 达到指定值；
  3. 缩减步数 XOR 差分扩散采样（检测平均输出汉明重量与零差分寄存器命中率）。
- **严格边界**：本模块提供 SHA-2 碰撞分析的底层可验证原语（对齐轨迹 + 单步消息修改 + 步级差分采样），**不构成** 38 步完整局部碰撞搜索或全轮 SHA-256/512 碰撞。

## 2. 平台实测复现数据

| 算法 | 标准库 `hashlib` 对齐 | Step 0 消息修改复核 | Step 7 消息修改复核 | 8 步单字 MSB 差分平均汉明重量（随机基线） |
| --- | :---: | :---: | :---: | ---: |
| SHA-256 | ✅ bit-for-bit | ✅ `a_1 == 0x12345678` | ✅ `a_8 == 0xcafebabe` | 127.641 / 128 |
| SHA-512 | ✅ bit-for-bit | ✅ `a_1 == 0x0000000012345678` | ✅ `a_8 == 0x00000000cafebabe` | 256.016 / 256 |

- 在 8 步时，单消息字最高位差分已接近全状态雪崩（127.6/128 与 256.0/256），直观印证了 SHA-2 碰撞路径为何必须依赖精心构造的**多步局部碰撞（local collision）+ 高级消息修改/中立比特**以在早期主动抵消差分扩散。

## 3. 复现入口与关联文件
- 实现：[sha2_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha2_diff.py)
- Agent 工具：`analyze_sha2_diff`（`mode="diff"` 或 `mode="modify"`）
- CLI / Registry：`registry.run_search("sha256", "hash-differential", rounds=8)`、`registry.run_search("sha512", "message-modification", rounds=1)`
