---
name: paper-liskov2002tweakable-bc
description: "Paper reproduction playbook for Moses Liskov, Ronald L. Rivest, David Wagner (2002, liskov2002tweakable-bc) - Tweakable Block Ciphers (Foundational LRW Framework Underlying XTS and TWEAKEY)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-XTS, AES-XTS, DEOXYS-BC, SKINNY, 1.1-A, liskov2002tweakable-bc]
---

# 论文复现指南：Tweakable Block Ciphers (Foundational LRW Framework Underlying XTS and TWEAKEY)（2002）

## 1. 论文信息与边界声明
- **论文**：Moses Liskov, Ronald L. Rivest, David Wagner, *"Tweakable Block Ciphers (Foundational LRW Framework Underlying XTS and TWEAKEY)"*（CRYPTO 2002 (LNCS 2442)，2002；库内 slug `liskov2002tweakable-bc`）。
- **原始链接**：https://doi.org/10.1007/3-540-45708-9_3
- **关联算法**：`sm4-xts`, `aes-xts`, `deoxys-bc`, `skinny`｜分类：`1.1-A`。
- **严格边界**：Verifies SM4-XTS tweak avalanche and Deoxys-BC 4-round TK1=10 active S-box lower bound via CP-SAT.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_liskov2002tweakable_bc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`7.558s`（命令：`symagent repro-paper liskov2002tweakable-bc`）。
- **实测核心指标**：
  - `paper_slug`: `liskov2002tweakable-bc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TBC tweak-avalanche (SM4-XTS) & Deoxys-BC 4r TK1=10 verified`
  - `metrics`: `{'tweak_diff_bits': 69, 'deoxys_4r_tk1': 10}`

## 4. 复现注意事项与易错陷阱
- SM4-XTS (GB/T 17964 / IEEE P1619) 要求双独立密钥 K1||K2（32 字节）且仅提供机密性不提供完整性认证，非整块尾数据须按 CTS 密文窃取规则交换末两块掩码顺序。
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liskov2002tweakable-bc
symagent repro-paper liskov2002tweakable-bc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
