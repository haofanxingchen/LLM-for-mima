---
name: paper-cid2017deoxys-i-tosc
description: "Paper reproduction playbook for Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song (2017, cid2017deoxys-i-tosc) - A Security Analysis of Deoxys-I and its Internal Tweakable Block Cipher Deoxys-BC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-I, DEOXYS-II, DEOXYS-BC, aead-tbc, cid2017deoxys-i-tosc]
---

# 论文复现指南：A Security Analysis of Deoxys-I and its Internal Tweakable Block Cipher Deoxys-BC（2017）

## 1. 论文信息与边界声明
- **论文**：Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song, *"A Security Analysis of Deoxys-I and its Internal Tweakable Block Cipher Deoxys-BC"*（IACR ToSC 2017(2)，2017；库内 slug `cid2017deoxys-i-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/661
- **关联算法**：`deoxys-i`, `deoxys-ii`, `deoxys-bc`｜分类：`aead-tbc`。
- **严格边界**：Deoxys-I-128-128 ΘCB3 single-pass AEAD round-trip verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_cid2017deoxys_i_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper cid2017deoxys-i-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `cid2017deoxys-i-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Deoxys-I-128-128 single-pass ΘCB3 seal/open with AAD verified`
  - `metrics`: `{'tag': 'a5cff2f98dd7c70277ba00ea679d8a9b'}`

## 4. 复现注意事项与易错陷阱
- Deoxys-I-128-128 (JoC 2021) 为单遍 ΘCB3 模式，与双遍抗重用 Deoxys-II 不同：Deoxys-I 采用 64-bit Nonce 且严格要求 Nonce 唯一，域前缀 {0x0,0x1,0x2,0x4,0x5,0x6} 位于调柄高 4 位。
- Deoxys-II-128-128 采用两遍 SIV 风格结构提供 Nonce 误用抗性（重复 Nonce 仅泄露相同消息相等性），不可与单遍 Nonce 尊重型 Deoxys-I 混为一谈。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cid2017deoxys-i-tosc
symagent repro-paper cid2017deoxys-i-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
