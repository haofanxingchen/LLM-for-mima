---
name: paper-bardeh2022aes-kr-tosc
description: "Paper reproduction playbook for Navid Ghaedi Bardeh, Vincent Rijmen (2022, bardeh2022aes-kr-tosc) - New Key-Recovery Attack on Reduced-Round AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, RIJNDAEL-256, exchange-attack, bardeh2022aes-kr-tosc]
---

# 论文复现指南：New Key-Recovery Attack on Reduced-Round AES（2022）

## 1. 论文信息与边界声明
- **论文**：Navid Ghaedi Bardeh, Vincent Rijmen, *"New Key-Recovery Attack on Reduced-Round AES"*（IACR ToSC 2022(2)，2022；库内 slug `bardeh2022aes-kr-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i2.43-62
- **关联算法**：`aes`, `rijndael-256`｜分类：`exchange-attack`。
- **严格边界**：实证 AES 对角线交换在一整轮 SB+SR+MC+ARK 后精准互换第 0 列并保持其余 3 列不变的交换性质。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces an improved exchange-attack key-recovery method on 6-round AES-128 reducing time complexity to 2^78.7 with minimal memory requirements compared to classical meet-in-the-middle attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_bardeh2022aes_kr`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bardeh2022aes-kr-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `exchange_col0_exact_swap`: `True`
  - `exchange_cols1_3_preserved`: `True`
  - `bardeh_rijmen_6r_aes128_time_log2`: `78.7`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bardeh2022aes-kr-tosc
symagent repro-paper bardeh2022aes-kr-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
