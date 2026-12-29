---
name: paper-shen2024multiplex-tosc
description: "Paper reproduction playbook for Yaobin Shen, Thomas Peters, François-Xavier Standaert (2024, shen2024multiplex-tosc) - Multiplex: TBC-Based Authenticated Encryption with Sponge-Like Rate"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, ASCON, mode-cryptanalysis, shen2024multiplex-tosc]
---

# 论文复现指南：Multiplex: TBC-Based Authenticated Encryption with Sponge-Like Rate（2024）

## 1. 论文信息与边界声明
- **论文**：Yaobin Shen, Thomas Peters, François-Xavier Standaert, *"Multiplex: TBC-Based Authenticated Encryption with Sponge-Like Rate"*（ToSC 2024(2)，2024；库内 slug `shen2024multiplex-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.1-34
- **关联算法**：`skinny`, `ascon`｜分类：`mode-cryptanalysis`。
- **严格边界**：ToSC 2024 Multiplex TBC-AEAD chaining & tag verification on SKINNY-128

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs Multiplex, a tweakable-block-cipher authenticated encryption mode achieving sponge-like high throughput with beyond-birthday security and clean masking resistance.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_shen2024multiplex_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper shen2024multiplex-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `shen2024multiplex-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Shen-Peters-Standaert Multiplex TBC-AEAD chaining invertibility & authentication tag verified on SKINNY-128`
  - `metrics`: `{'tbc': 'SKINNY-128/128', 'roundtrip_ok': True, 'tag_prefix': 'f85cfcf0970439dc'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shen2024multiplex-tosc
symagent repro-paper shen2024multiplex-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
