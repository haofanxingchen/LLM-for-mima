---
name: paper-florez2024sum-zip-ac
description: "Paper reproduction playbook for Antonio Flórez-Gutiérrez, Lorenzo Grassi, Gregor Leander, Ferdinand Sibleyras, Yosuke Todo (2024, florez2024sum-zip-ac) - General Practical Cryptanalysis of the Sum of Round-Reduced Block Ciphers and ZIP-AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-CTR, integral-mode-cryptanalysis, florez2024sum-zip-ac]
---

# 论文复现指南：General Practical Cryptanalysis of the Sum of Round-Reduced Block Ciphers and ZIP-AES（2024）

## 1. 论文信息与边界声明
- **论文**：Antonio Flórez-Gutiérrez, Lorenzo Grassi, Gregor Leander, Ferdinand Sibleyras, Yosuke Todo, *"General Practical Cryptanalysis of the Sum of Round-Reduced Block Ciphers and ZIP-AES"*（ASIACRYPT 2024，2024；库内 slug `florez2024sum-zip-ac`）。
- **原始链接**：https://doi.org/10.1007/978-981-96-0947-5_10
- **关联算法**：`aes`, `aes-ctr`｜分类：`integral-mode-cryptanalysis`。
- **严格边界**：实测两路独立 3 轮 AES 异或和的完整 16 字节零和积分不变量与 4 轮扩散对照，复现 ASIACRYPT 2024 ZIP-AES 机制。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents practical cryptanalytic distinguishers and key-recovery attacks on the XOR sum of round-reduced block ciphers (CENC / XORP / EDM) and ZIP-AES, breaking 5-round sum-of-AES practically.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_florez2024sum_zip`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.023s`（命令：`symagent repro-paper florez2024sum-zip-ac`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sum_of_3r_aes_zero_sum_bytes`: `16`
  - `sum_of_4r_aes_nonzero_bytes`: `16`
  - `zip_aes_practical_break_rounds`: `5`

## 4. 复现注意事项与易错陷阱
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper florez2024sum-zip-ac
symagent repro-paper florez2024sum-zip-ac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
