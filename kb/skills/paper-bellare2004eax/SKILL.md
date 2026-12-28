---
name: paper-bellare2004eax
description: "Paper reproduction playbook for Mihir Bellare, Phillip Rogaway, David Wagner (2004, bellare2004eax) - The EAX Mode of Operation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-EAX, 1.3-K, bellare2004eax]
---

# 论文复现指南：The EAX Mode of Operation（2004）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Phillip Rogaway, David Wagner, *"The EAX Mode of Operation"*（FSE 2004 / LNCS 3017，2004；库内 slug `bellare2004eax`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-25937-4_25
- **关联算法**：`aes-eax`｜分类：`1.3-K`。
- **严格边界**：Cross-verifies pure-Python AES-EAX against PyCryptodome AES.MODE_EAX with AAD and 1-bit tag tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the provably secure two-pass online AEAD mode EAX combining CTR mode with domain-separated OMAC^0/1/2 authentication.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_bellare2004eax`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.031s`（命令：`symagent repro-paper bellare2004eax`）。
- **实测核心指标**：
  - `pycryptodome_exact`: `True`
  - `roundtrip_ok`: `True`
  - `tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-EAX (FSE 2004 / ISO 19772) 必须对 Nonce/AAD/密文分别施加 OMAC^0/OMAC^1/OMAC^2 三重 128-bit 域前缀；严禁使用省略域前缀且已被 FSE 2013 单次查询攻破的 ANSI C12.22 EAX-prime 变体。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2004eax
symagent repro-paper bellare2004eax --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
