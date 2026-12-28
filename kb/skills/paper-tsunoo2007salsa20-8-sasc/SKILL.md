---
name: paper-tsunoo2007salsa20-8-sasc
description: "Paper reproduction playbook for Yukiyasu Tsunoo, Teruo Saito, Hiroyasu Kubo, Tomoyasu Suzaki, Hiroki Nakashima (2007, tsunoo2007salsa20-8-sasc) - Differential Cryptanalysis of Salsa20/8"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SALSA20-8, SALSA20, stream-arx, tsunoo2007salsa20-8-sasc]
---

# 论文复现指南：Differential Cryptanalysis of Salsa20/8（2007）

## 1. 论文信息与边界声明
- **论文**：Yukiyasu Tsunoo, Teruo Saito, Hiroyasu Kubo, Tomoyasu Suzaki, Hiroki Nakashima, *"Differential Cryptanalysis of Salsa20/8"*（ECRYPT SASC 2007，2007；库内 slug `tsunoo2007salsa20-8-sasc`）。
- **原始链接**：https://www.ecrypt.eu.org/stream/papersdir/2007/010.pdf
- **关联算法**：`salsa20-8`, `salsa20`｜分类：`stream-arx`。
- **严格边界**：Bit-exact Salsa20/8 block cross-verification vs RFC 7914 Core.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_tsunoo2007salsa20_8_sasc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper tsunoo2007salsa20-8-sasc`）。
- **实测核心指标**：
  - `paper_slug`: `tsunoo2007salsa20-8-sasc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Salsa20/8 block verified bit-exact against RFC 7914 Salsa20/8 Core`
  - `metrics`: `{'ks_prefix': '9f591da5f99c2354'}`

## 4. 复现注意事项与易错陷阱
- Salsa20/8 仅有 4 次双轮，已被 FSE 2008 / ICISC 2012 PNB 差分-线性攻击在 2^250 复杂度下攻破全 8 轮，仅适合作为 scrypt 内部高内存混合核，不宜单独用作长期流加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tsunoo2007salsa20-8-sasc
symagent repro-paper tsunoo2007salsa20-8-sasc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
