---
name: paper-albrecht2009ssh-cbc-sp
description: "Paper reproduction playbook for Martin R. Albrecht, Kenneth G. Paterson, Gaven J. Watson (2009, albrecht2009ssh-cbc-sp) - Plaintext Recovery Attacks Against SSH (CBC Mode Chaining and 64-Bit Block Exposure)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, CMAC-TDES, mode-attack, albrecht2009ssh-cbc-sp]
---

# 论文复现指南：Plaintext Recovery Attacks Against SSH (CBC Mode Chaining and 64-Bit Block Exposure)（2009）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Kenneth G. Paterson, Gaven J. Watson, *"Plaintext Recovery Attacks Against SSH (CBC Mode Chaining and 64-Bit Block Exposure)"*（IEEE S&P 2009，2009；库内 slug `albrecht2009ssh-cbc-sp`）。
- **原始链接**：https://doi.org/10.1109/SP.2009.22
- **关联算法**：`aes-cbc`, `cmac-tdes`｜分类：`mode-attack`。
- **严格边界**：Unauthenticated CBC deterministic next-block bit-flip

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_albrecht2009ssh_cbc_sp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper albrecht2009ssh-cbc-sp`）。
- **实测核心指标**：
  - `paper_slug`: `albrecht2009ssh-cbc-sp`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Unauthenticated AES-CBC deterministic next-block bit-flip malleability demonstrated`
  - `metrics`: `{'forged_block1': 'AMOUNT=90001000$'}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- TDEA-CMAC / 3DES-CMAC (SP 800-38B §D.2) 分组宽仅 64-bit，GF(2^64) 子密钥倍乘常量为 0x1B（非 128-bit 的 0x87），且在 2^32 分组处面临生日碰撞伪造界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper albrecht2009ssh-cbc-sp
symagent repro-paper albrecht2009ssh-cbc-sp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
