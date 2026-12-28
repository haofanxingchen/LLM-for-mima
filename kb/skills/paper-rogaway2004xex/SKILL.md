---
name: paper-rogaway2004xex
description: "Paper reproduction playbook for Phillip Rogaway (2004, rogaway2004xex) - Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, AES-OCB2, 1.3-K, rogaway2004xex]
---

# 论文复现指南：Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC（2004）

## 1. 论文信息与边界声明
- **论文**：Phillip Rogaway, *"Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC"*（ASIACRYPT 2004，2004；库内 slug `rogaway2004xex`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-30539-2_2
- **关联算法**：`aes-xts`, `aes-ocb2`｜分类：`1.3-K`。
- **严格边界**：Verifies IEEE 1619 XTS-AES Test Vector 1 and GF(2^128) tweak avalanche independence.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the XEX tweakable block cipher construction powering IEEE 1619 XTS-AES disk encryption and refines OCB into OCB2 and PMAC1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_rogaway2004xex`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper rogaway2004xex`）。
- **实测核心指标**：
  - `ieee1619_vec1_ok`: `True`
  - `roundtrip_ok`: `True`
  - `tweak_avalanche_bits`: `133`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- OCB2 (ISO/IEC 19772) 因将 L 与末块偏移量线性耦合存在 Inoue-Iwata-Minematsu-Poettering (CRYPTO 2019) 的 1 次查询最小伪造漏洞，严禁生产部署，必须迁移至 OCB3 (RFC 7253)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rogaway2004xex
symagent repro-paper rogaway2004xex --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
