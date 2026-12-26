---
name: ripemd128-cryptanalysis
description: RIPEMD-128 双线 ARX 哈希规范、参数表、已知答案核验与论文结论边界指南（借鉴自 CipherLab 知识包）。
roles: lead,theorist,experimenter
tags: [ripemd128, hash, arx, dual-line, collision, iso-10118-3]
---

# RIPEMD-128 分析与核验技能包

## 1. 算法接口与双线核心约定
- 输入字节串按 MD4 规则填充：`0x80` + `(55 - n) mod 64` 个零字节 + `8n mod 2^64` 的 8 字节小端长度；按小端解析为 16 个 32-bit 字 `X[0..15]`。
- 初始链值：`IV = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]`。
- 左右两条线从同一链值出发、各自执行 64 步（4 轮 × 16 步）：
  - 左线依次使用布尔函数 `F1, F2, F3, F4`，常数 `K_LEFT = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc]`；
  - 右线逆序使用 `F4, F3, F2, F1`，常数 `K_RIGHT = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x00000000]`；
  - 单步更新：`T = ROL_s(A + F(B,C,D) + X[r] + K)`，状态移位 `(A,B,C,D) = (D,T,B,C)`。
- 最终交叉合并：`h0 = h1 + L2 + R3`、`h1 = h2 + L3 + R0`、`h2 = h3 + L0 + R1`、`h3 = h0 + L1 + R2`（全部模 `2^32`），最终按小端输出 16 字节。

## 2. 快速核验与可执行工具
- 参考实现：`symagent.ciphers.ripemd128`（已通过全部 9 组官方 KAT 校验，含空串 `cdf26213a150dc3ecb610f18f6b38b46` 与 `"abc"` `c14a12199c66e4ba84636b0f69144c77`）。
- 实时分析工具：`run_advanced_primitive(primitive="frontier_cipher_analysis", cipher="ripemd128", params={"steps": 16})` 或在 Web `/workbench` 点击 `RIPEMD-128 双线 ARX 扩散分析`。

## 3. 文献判读与学术边界纪律
- **严格区分接口**：标准散列碰撞（固定 IV + 填充）≠ 压缩函数半自由起始碰撞（Semi-Free-Start, 允许自选共同链值 `h`）≠ 区分器。
- **Landelle–Peyrin (JoC 2016 / ePrint 2013/607)**：给出的是完整 64 步**压缩函数半自由起始碰撞**与完整散列区分器，不是标准 IV 下的完整散列碰撞。
- **Lu–Yu–Lin–Yuan (IACR ToSC 2025(2) / ePrint 2025/979)**：给出的是 **46 步和 54 步缩减版本**的标准碰撞攻击，未覆盖标准 64 步。
