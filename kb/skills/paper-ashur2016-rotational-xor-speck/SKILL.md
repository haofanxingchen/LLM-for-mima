---
name: paper-ashur2016-rotational-xor-speck
description: Paper reproduction playbook for Ashur & Liu (ToSC 2016) and Biryukov & Nikolic (FSE 2010) Rotational-XOR (RX) exact modular-addition probability and reduced-round SPECK32/64 distinguisher.
roles: lead, theorist, experimenter
tags: [paper-reproduction, rotational-xor, RX, ARX, SPECK, modular-addition, ToSC-2016]
---

# 论文复现指南：ARX 旋转异或（Rotational-XOR）差分分析（FSE 2010 / ToSC 2016）

## 1. 论文信息与边界声明
- **论文**：
  - Alex Biryukov, Ivica Nikolić, *"Automatic Search for Related-Key Differential Characteristics in Byte-Oriented Block Ciphers"* & Dmitry Khovratovich, Ivica Nikolić, *"Rotational Cryptanalysis of ARX"*（FSE 2010）；
  - Tomer Ashur, Yunwen Liu, *"Rotational Cryptanalysis in the Presence of Constants"*（IACR ToSC 2016，提出 RX-differential 精确模加概率理论）。
- **复现对象**：
  1. $O(n)$ 双进位状态自动机精确计算模加 RX 概率 $p_{\mathrm{rx}}(\gamma; a, b, c)$，支持任意字长 $n$、任意旋转偏移 $\gamma$ 与任意 XOR 偏移 $(a, b, c)$；
  2. 与 Khovratovich–Nikolić 闭式公式及小字长穷举核对零误差；
  3. 在缩减轮 **SPECK32/64（1–4 轮，相关旋转轮密钥 $\gamma=1$）** 上开展 fresh-key 经验采样，验证理论 RX 概率与实测命中率高度一致。
- **严格边界**：本复现针对缩减轮相关旋转轮密钥模型下的区分器验证，不包含完整 22 轮 SPECK32/64 密钥恢复与常数注入下的 SAT 自动 RX 搜索。

## 2. 精确 $O(n)$ 进位自动机
对 $x' = (x \lll \gamma) \oplus a,\; y' = (y \lll \gamma) \oplus b,\; z' = (z \lll \gamma) \oplus c$，将模加拆分为两个耦合位段 $i \in [0, n-\gamma-1] \leftrightarrow j = i+\gamma$ 与 $i \in [n-\gamma, n-1] \leftrightarrow j = i-(n-\gamma)$，分别做 $4 \times 4$ 进位状态矩阵连乘并在边界进位 $(c_{1,\text{mid}}, c_{2,\text{mid}}) \in \{0,1\}^2$ 上求和：
- 当 $a=b=c=0, n=16, \gamma=1$ 时：
  - 自动机输出：`0.3750114441`
  - Khovratovich–Nikolić 闭式公式 $\frac{1}{4}(1 + 2^{-1} + 2^{-15} + 2^{-16})$：`0.3750114441`（误差 `0.00e+00`）。

## 3. SPECK32/64（1–4 轮，$\gamma=1$，8192 次新鲜随机密钥采样）实测数据

| 轮数 | 理论概率 $\log_2 p_{\mathrm{theo}}$ | 实测概率 $\log_2 p_{\mathrm{emp}}$ | 命中次数 / 8192 | 随机基线 | 区分结论 |
| ---: | ---: | ---: | ---: | ---: | :---: |
| 1 轮 | -1.4150 | -1.3987 | 3107 / 8192 | -32.0 | ✅ distinguished |
| 2 轮 | -2.8300 | -2.8579 | 1130 / 8192 | -32.0 | ✅ distinguished |
| 3 轮 | -4.2450 | -4.2451 | 432 / 8192 | -32.0 | ✅ distinguished |
| 4 轮 | -5.6600 | -5.6337 | 165 / 8192 | -32.0 | ✅ distinguished |

理论值与 fresh-key 实测值在 1–4 轮全线吻合误差 $< 0.03$ bit。

## 4. 复现入口与关联文件
- 实现：[rotational_xor.py](file:///d:/毕设相关/symagent/src/symagent/analysis/rotational_xor.py)
- Agent 工具：`analyze_rotational_xor`
- CLI / Registry：`registry.run_search("speck", "rotational-xor", rounds=3)`
