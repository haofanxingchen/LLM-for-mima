---
name: paper-joux2003ofb-cycle
description: "Paper reproduction playbook for Antoine Joux, Gwenaëlle Martinet, Frédéric Valette (2003, joux2003ofb-cycle) - Short-Cycle and Malleability Risks in Unauthenticated CFB and OFB Block Cipher Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CFB, AES-OFB, SM4-CFB, block-mode-cryptanalysis, joux2003ofb-cycle]
---

# 论文复现指南：Short-Cycle and Malleability Risks in Unauthenticated CFB and OFB Block Cipher Modes（2003）

## 1. 论文信息与边界声明
- **论文**：Antoine Joux, Gwenaëlle Martinet, Frédéric Valette, *"Short-Cycle and Malleability Risks in Unauthenticated CFB and OFB Block Cipher Modes"*（FSE 2003 (LNCS 2887)，2003；库内 slug `joux2003ofb-cycle`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-39887-5_10
- **关联算法**：`aes-cfb`, `aes-ofb`, `sm4-cfb`｜分类：`block-mode-cryptanalysis`。
- **严格边界**：Live AES-OFB IV-reuse XOR leak & deterministic bit-flip malleability.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_joux2003ofb_cycle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper joux2003ofb-cycle`）。
- **实测核心指标**：
  - `paper_slug`: `joux2003ofb-cycle`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-OFB IV-reuse two-time-pad XOR leak & deterministic ciphertext malleability verified`
  - `metrics`: `{'malleability_exact': True}`

## 4. 复现注意事项与易错陷阱
- AES-CFB128 (SP 800-38A) 仅提供机密性且无完整性校验，密文比特翻转将可控篡改对应明文位并破坏下一块，必须搭配 MAC 或迁移至 AEAD。
- AES-OFB (SP 800-38A) 为纯同步密钥流模式，IV 重用即触发二时光垫明文异或泄露且对密文篡改毫无察觉。
- SM4-CFB128 (GB/T 17964-2021) 为无认证自同步反馈模式，需使用不可预测随机 128-bit IV 并在需要防篡改时切换至 SM4-GCM 或 SM4-CCM。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper joux2003ofb-cycle
symagent repro-paper joux2003ofb-cycle --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
