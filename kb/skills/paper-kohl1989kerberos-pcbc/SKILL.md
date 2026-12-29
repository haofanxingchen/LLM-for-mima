---
name: paper-kohl1989kerberos-pcbc
description: "Paper reproduction playbook for John T. Kohl (1989, kohl1989kerberos-pcbc) - The Use of Encryption in Kerberos for Network Authentication"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-PCBC, DES, mode-cryptanalysis, kohl1989kerberos-pcbc]
---

# 论文复现指南：The Use of Encryption in Kerberos for Network Authentication（1989）

## 1. 论文信息与边界声明
- **论文**：John T. Kohl, *"The Use of Encryption in Kerberos for Network Authentication"*（CRYPTO 1989 (LNCS 435)，1989；库内 slug `kohl1989kerberos-pcbc`）。
- **原始链接**：https://doi.org/10.1007/0-387-34805-0_4
- **关联算法**：`aes-pcbc`, `des`｜分类：`mode-cryptanalysis`。
- **严格边界**：CRYPTO 1989 Kohl Kerberos v4 PCBC 2-block ciphertext swap cancellation

## 2. 论文核心要点
- **核心摘要与技术贡献**：Documents Kerberos v4's Propagating CBC (PCBC) mode and exposes the classic two-block ciphertext-swap flaw in which swapping C_i and C_{i+1} cancels error propagation from block P_{i+2} onward, breaking PCBC integrity.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_kohl1989kerberos_pcbc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kohl1989kerberos-pcbc`）。
- **实测核心指标**：
  - `paper_slug`: `kohl1989kerberos-pcbc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Kohl (CRYPTO 1989) PCBC 2-block swap cancellation proven live: swapping C0<->C1 leaves P2 and trailing checksum P3 100% intact`
  - `metrics`: `{'swapped_blocks': 'C0<->C1', 'p2_intact': True, 'p3_checksum_intact': True}`

## 4. 复现注意事项与易错陷阱
- Kerberos v4 PCBC 模式存在 Kohl (CRYPTO 1989) 相邻两密文块交换抵消缺陷（交换 C_i 与 C_{i+1} 后 P_{i+2} 及末尾校验和完全恢复原值），严禁用于任何新系统。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kohl1989kerberos-pcbc
symagent repro-paper kohl1989kerberos-pcbc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
