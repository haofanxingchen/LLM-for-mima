---
name: paper-minematsu2013eax-prime
description: "Paper reproduction playbook for Kazuhiko Minematsu, Stefan Lucks, Hiraku Morita, Tetsu Iwata (2013, minematsu2013eax-prime) - Breaking EAX-Prime: Forgery and Key Recovery on ANSI C12.22"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-EAX, 1.3-J, minematsu2013eax-prime]
---

# 论文复现指南：Breaking EAX-Prime: Forgery and Key Recovery on ANSI C12.22（2013）

## 1. 论文信息与边界声明
- **论文**：Kazuhiko Minematsu, Stefan Lucks, Hiraku Morita, Tetsu Iwata, *"Breaking EAX-Prime: Forgery and Key Recovery on ANSI C12.22"*（FSE 2013 / ePrint 2012/018，2013；库内 slug `minematsu2013eax-prime`）。
- **原始链接**：https://eprint.iacr.org/2012/018
- **关联算法**：`aes-eax`｜分类：`1.3-J`。
- **严格边界**：Verifies strict OMAC^0/1/2 domain separation in standard AES-EAX contrasting the broken ANSI C12.22 EAX-prime.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates trivial single-query forgeries against the modified ANSI C12.22 EAX-prime variant while reaffirming standard FSE 2004 EAX security.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_minematsu2013eax_prime`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper minematsu2013eax-prime`）。
- **实测核心指标**：
  - `omac_domains_distinct`: `True`
  - `n_mac_hex`: `d6bff42196c0eb62`
  - `h_mac_hex`: `baaf56245a7ac074`
  - `c_mac_hex`: `47bc2332bd11e8f3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-EAX (FSE 2004 / ISO 19772) 必须对 Nonce/AAD/密文分别施加 OMAC^0/OMAC^1/OMAC^2 三重 128-bit 域前缀；严禁使用省略域前缀且已被 FSE 2013 单次查询攻破的 ANSI C12.22 EAX-prime 变体。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper minematsu2013eax-prime
symagent repro-paper minematsu2013eax-prime --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
