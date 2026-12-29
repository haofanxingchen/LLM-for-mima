---
name: paper-shahmirzadi2021aes-1st-tches
description: "Paper reproduction playbook for Aein Rezaei Shahmirzadi, Dušan Božilov, Amir Moradi (2021, shahmirzadi2021aes-1st-tches) - New First-Order Secure AES Performance Records"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-192-GCM, AES-256-EAX, side-channel-masking, shahmirzadi2021aes-1st-tches]
---

# 论文复现指南：New First-Order Secure AES Performance Records（2021）

## 1. 论文信息与边界声明
- **论文**：Aein Rezaei Shahmirzadi, Dušan Božilov, Amir Moradi, *"New First-Order Secure AES Performance Records"*（IACR TCHES 2021(2)，2021；库内 slug `shahmirzadi2021aes-1st-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i2.304-327
- **关联算法**：`aes`, `aes-192-gcm`, `aes-256-eax`｜分类：`side-channel-masking`。
- **严格边界**：实测 AES-256-EAX 认证加密往返与 256 元 AES 塔域逆元 S 盒全双射性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Sets first-order glitch-extended probing-secure hardware area and latency records for the AES S-box using optimized tower-field sharing with minimal fresh randomness.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_shahmirzadi2021aes_1st`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper shahmirzadi2021aes-1st-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_eax_and_sbox_ok`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-192-GCM 与 AES-128/256-GCM 一样不具备密钥承诺（可用 GF(2^128) 线性求解构造隐形蝾螈多密钥碰撞），且严禁重用 96-bit Nonce。
- Bellare-Rogaway-Wagner AES-256-EAX 支持任意长度 Nonce 与三路 OMAC 域隔离，但经典伪造界仍受 128-bit OMAC 2^64 生日界限制。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shahmirzadi2021aes-1st-tches
symagent repro-paper shahmirzadi2021aes-1st-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
