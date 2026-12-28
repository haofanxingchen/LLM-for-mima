---
name: paper-canteaut2016kreyvium
description: "Paper reproduction playbook for Anne Canteaut, Sergiu Carpov, Caroline Fontaine, Tancrède Lepoint, María Naya-Plasencia, Pascal Paillier, Renaud Sirdey (2016, canteaut2016kreyvium) - Stream Ciphers: A Practical Solution for Efficient Homomorphic-Ciphertext Compression (Kreyvium)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KREYVIUM, TRIVIUM, stream-cipher-fhe, canteaut2016kreyvium]
---

# 论文复现指南：Stream Ciphers: A Practical Solution for Efficient Homomorphic-Ciphertext Compression (Kreyvium)（2016）

## 1. 论文信息与边界声明
- **论文**：Anne Canteaut, Sergiu Carpov, Caroline Fontaine, Tancrède Lepoint, María Naya-Plasencia, Pascal Paillier, Renaud Sirdey, *"Stream Ciphers: A Practical Solution for Efficient Homomorphic-Ciphertext Compression (Kreyvium)"*（FSE 2016 (LNCS 9783, pp. 313-333) / Journal of Cryptology，2016；库内 slug `canteaut2016kreyvium`）。
- **原始链接**：https://eprint.iacr.org/2015/113
- **关联算法**：`kreyvium`, `trivium`｜分类：`stream-cipher/fhe`。
- **严格边界**：Kreyvium 1152-clock FHE stream roundtrip, 100-clock 4-bit IV cube zero-sum verification, and 1-bit IV flip full-round avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the 128-bit FHE-friendly stream cipher Kreyvium extending Trivium with two 128-bit rotating registers K* and IV* to enable low-multiplicative-depth homomorphic transciphering.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_canteaut2016kreyvium`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper canteaut2016kreyvium`）。
- **实测核心指标**：
  - `roundtrip_1152_ok`: `True`
  - `reduced_100clock_4bit_cube_zero_sum`: `True`
  - `full_1152_1bit_iv_avalanche`: `65`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Kreyvium 扩展 Trivium 加入两个 128 位循环移位寄存器 K*/IV* 以适配 FHE 转密，但 1152 拍初始化后降轮立方攻击（ePrint 2024/342）可恢复高达 899 拍超多项式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper canteaut2016kreyvium
symagent repro-paper canteaut2016kreyvium --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`
