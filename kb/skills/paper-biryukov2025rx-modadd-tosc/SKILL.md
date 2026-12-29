---
name: paper-biryukov2025rx-modadd-tosc
description: "Paper reproduction playbook for Alex Biryukov, Baptiste Lambin, Aleksei Udovenko (2025, biryukov2025rx-modadd-tosc) - Exact Formula for RX-Differential Probability through Modular Addition for All Rotations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, THREEFISH-1024, XXTEA, HALFSIPHASH, rotational-xor, biryukov2025rx-modadd-tosc]
---

# 论文复现指南：Exact Formula for RX-Differential Probability through Modular Addition for All Rotations（2025）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Baptiste Lambin, Aleksei Udovenko, *"Exact Formula for RX-Differential Probability through Modular Addition for All Rotations"*（ToSC 2025(1)，2025；库内 slug `biryukov2025rx-modadd-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.542-591
- **关联算法**：`speck`, `threefish-1024`, `xxtea`, `halfsiphash`｜分类：`rotational-xor`。
- **严格边界**：ToSC 2025 exact RX modular addition probability formula exhaustive check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Derives the closed-form exact rotational-XOR (RX) differential transition probability through n-bit modular addition for arbitrary rotation offsets, generalizing prior gamma=1 formulas across all ARX ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_biryukov2025rx_modadd_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper biryukov2025rx-modadd-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `biryukov2025rx-modadd-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2025 Biryukov-Lambin-Udovenko exact RX modular addition formula verified exhaustively for gamma=1,2,3 on n=6 bits`
  - `metrics`: `{'n_bits': 6, 'exact_rx_probs_by_gamma': {1: 0.386719, 2: 0.332031, 3: 0.316406}}`

## 4. 复现注意事项与易错陷阱
- Skein v1.3 1024-bit 可调分组密码 Threefish-1024 采用 80 轮 16×64-bit 纯 ARX 混合与表 4 专用旋转常数 R[8][8]，相关密钥旋转/回旋镖分析须准确建模每 4 轮一次的子密钥+调柄注入。
- Wheeler-Needham 1998 XXTEA (BTEA) 的完整循环次数 q=6+floor(52/n) 在 n>=53 个 32-bit 字时坍缩至仅 6 循环，已被 Yarrkov (ePrint 2010/254) 以 2^59 选择明文攻破，严禁用于大块高安全加密。
- Aumasson-Bernstein HalfSipHash-2-4 仅具 64-bit 密钥与 128-bit 状态，严格定位于 32 位哈希表抗 DoS 碰撞，严禁充当 128-bit 密码学 MAC 或密钥派生原语。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2025rx-modadd-tosc
symagent repro-paper biryukov2025rx-modadd-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
