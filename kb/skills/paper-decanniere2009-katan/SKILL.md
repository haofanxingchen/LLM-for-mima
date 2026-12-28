---
name: paper-decanniere2009-katan
description: "Paper reproduction playbook for Christophe De Cannière, Orr Dunkelman, Miroslav Knežević (2009, decanniere2009katan) - KATAN and KTANTAN — A Family of Small and Efficient Hardware-Oriented Block Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KATAN, 1.3-design, decanniere2009katan]
---

# 论文复现指南：KATAN and KTANTAN — A Family of Small and Efficient Hardware-Oriented Block Ciphers（2009）

## 1. 论文信息与边界声明
- **论文**：Christophe De Cannière, Orr Dunkelman, Miroslav Knežević, *"KATAN and KTANTAN — A Family of Small and Efficient Hardware-Oriented Block Ciphers"*（CHES 2009 (LNCS 5747, pp. 272-288)，2009；库内 slug `decanniere2009katan`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-04138-9_20
- **关联算法**：`katan`｜分类：`1.3/design`。
- **严格边界**：严格边界：验证 KATAN32/48/64 254 轮双 NLFSR 双向加解密与 254 位不规则常量 IR 序列。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the ultra-lightweight 254-round dual-NLFSR hardware block cipher family KATAN32/48/64 and KTANTAN32/48/64 with 80-bit keys.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_505_decanniere2009_katan`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper decanniere2009katan`）。
- **实测核心指标**：
  - `katan32_ok`: `True`
  - `katan48_ok`: `True`
  - `katan64_ok`: `True`
  - `ir_length`: `254`
  - `ir_ones_count`: `128`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KATAN32/48/64 的 L1/L2 移位方向、不规则常量 IR 序列（x^8+x^7+x^5+x^3+1）与 80 位密钥 LFSR 比特序需严格对齐；全 0 明文+全 0 密钥为齐次不动点，测试须使用非零密钥或非零明文。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper decanniere2009katan
symagent repro-paper decanniere2009katan --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
