---
name: paper-isobe2013-katan-mitm
description: "Paper reproduction playbook for Takanori Isobe, Kyoji Shibutani (2013, isobe2013katan-mitm) - All Subkeys Recovery Attack on Block Ciphers: Extending Meet-in-the-Middle Approach"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KATAN, 1.1-E, isobe2013katan-mitm]
---

# 论文复现指南：All Subkeys Recovery Attack on Block Ciphers: Extending Meet-in-the-Middle Approach（2013）

## 1. 论文信息与边界声明
- **论文**：Takanori Isobe, Kyoji Shibutani, *"All Subkeys Recovery Attack on Block Ciphers: Extending Meet-in-the-Middle Approach"*（SAC 2012 / LNCS 7707 (pp. 202-221)，2013；库内 slug `isobe2013katan-mitm`）。
- **原始链接**：https://eprint.iacr.org/2012/593
- **关联算法**：`katan`｜分类：`1.1/E`。
- **严格边界**：严格边界：实证验证 KATAN32 前 39 轮与密钥比特 k79 完全独立并在第 40 轮激活（多维 MitM 全子密钥恢复窗口），不含 153 轮 2^78.5 密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends single-key meet-in-the-middle cryptanalysis via all-subkeys recovery and multidimensional MitM, attacking up to 153/254 rounds of KATAN32, 129/254 rounds of KATAN48, and 119/254 rounds of KATAN64.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_506_isobe2013_katan_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper isobe2013katan-mitm`）。
- **实测核心指标**：
  - `keybit79_independent_through_39r`: `True`
  - `keybit79_activates_at_40r`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KATAN32/48/64 的 L1/L2 移位方向、不规则常量 IR 序列（x^8+x^7+x^5+x^3+1）与 80 位密钥 LFSR 比特序需严格对齐；全 0 明文+全 0 密钥为齐次不动点，测试须使用非零密钥或非零明文。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper isobe2013katan-mitm
symagent repro-paper isobe2013katan-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
