---
name: paper-bock2023whitebox-tches
description: "Paper reproduction playbook for Estuardo Alpirez Bock, Chris Brzuska, Russell W. F. Lai (2023, bock2023whitebox-tches) - On Provable White-Box Security in the Strong Incompressibility Model"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-256-CBC, SM4, whitebox-cryptography, bock2023whitebox-tches]
---

# 论文复现指南：On Provable White-Box Security in the Strong Incompressibility Model（2023）

## 1. 论文信息与边界声明
- **论文**：Estuardo Alpirez Bock, Chris Brzuska, Russell W. F. Lai, *"On Provable White-Box Security in the Strong Incompressibility Model"*（IACR TCHES 2023(4)，2023；库内 slug `bock2023whitebox-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i4.167-187
- **关联算法**：`aes`, `aes-256-cbc`, `sm4`｜分类：`whitebox-cryptography`。
- **严格边界**：核验 NIST SP 800-38A §F.2.5 AES-256-CBC 官方向量并核算白盒 T-box 最小不可压缩表长 163,840 B。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes strong incompressibility security notions for white-box symmetric encryption constructions and derives lower bounds on program size vs key-extraction resistance.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_bock2023whitebox`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper bock2023whitebox-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_cbc_nist_exact`: `True`
  - `chow_tbox_min_bytes`: `163840`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38A §F.2.5 AES-256-CBC 若缺少认证标签或暴露填充错误，同样可在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机完全解密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bock2023whitebox-tches
symagent repro-paper bock2023whitebox-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
