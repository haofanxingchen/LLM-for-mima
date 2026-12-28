---
name: paper-valsorda2024xaes256gcm
description: "Paper reproduction playbook for Filippo Valsorda (2024, valsorda2024xaes256gcm) - XAES-256-GCM: Extended-Nonce AES-256-GCM with Two-Call Subkey Derivation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XAES-256-GCM, AES-GCM, AES, aead-extended-nonce, valsorda2024xaes256gcm]
---

# 论文复现指南：XAES-256-GCM: Extended-Nonce AES-256-GCM with Two-Call Subkey Derivation（2024）

## 1. 论文信息与边界声明
- **论文**：Filippo Valsorda, *"XAES-256-GCM: Extended-Nonce AES-256-GCM with Two-Call Subkey Derivation"*（C2SP Specification 2024，2024；库内 slug `valsorda2024xaes256gcm`）。
- **原始链接**：https://c2sp.org/XAES-256-GCM
- **关联算法**：`xaes-256-gcm`, `aes-gcm`, `aes`｜分类：`aead-extended-nonce`。
- **严格边界**：Exact C2SP XAES-256-GCM 192-bit nonce official vector verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_valsorda2024xaes256gcm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper valsorda2024xaes256gcm`）。
- **实测核心指标**：
  - `paper_slug`: `valsorda2024xaes256gcm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `C2SP XAES-256-GCM official 192-bit nonce vector & decrypt verified bit-exact`
  - `metrics`: `{'ct_tag': 'ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271'}`

## 4. 复现注意事项与易错陷阱
- XAES-256-GCM (C2SP 2024) 的前 12 字节 Nonce 经 CMAC 子密钥 K1 域分隔前缀 0x00015800/0x00025800 派生一次性 256-bit 会话密钥 K_x，后 12 字节直入标准 AES-256-GCM，不可直接复用于多条相同 Nonce 消息。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper valsorda2024xaes256gcm
symagent repro-paper valsorda2024xaes256gcm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
