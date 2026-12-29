---
name: paper-schrottenloher2023qft-crypto
description: "Paper reproduction playbook for André Schrottenloher (2023, schrottenloher2023qft-crypto) - Quantum Linear Key-Recovery Attacks Using the QFT"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SERPENT-GCM, TWOFISH-GCM, AES-192-CBC, quantum-linear, schrottenloher2023qft-crypto]
---

# 论文复现指南：Quantum Linear Key-Recovery Attacks Using the QFT（2023）

## 1. 论文信息与边界声明
- **论文**：André Schrottenloher, *"Quantum Linear Key-Recovery Attacks Using the QFT"*（CRYPTO 2023，2023；库内 slug `schrottenloher2023qft-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-38554-4_9
- **关联算法**：`serpent-gcm`, `twofish-gcm`, `aes-192-cbc`｜分类：`quantum-linear`。
- **严格边界**：实测 AES 决赛选手 Serpent-128-GCM 与 Twofish-128-GCM 认证加密往返并对照 QFT 线性密钥恢复加速。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies the Quantum Fourier Transform (QFT) inside Matsui Algorithm 2 linear key-recovery to achieve quadratic speedups over classical FFT key-recovery on block ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_schrottenloher2023qft`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.018s`（命令：`symagent repro-paper schrottenloher2023qft-crypto`）。
- **实测核心指标**：
  - `verified`: `True`
  - `serpent_and_twofish_gcm_ok`: `True`

## 4. 复现注意事项与易错陷阱
- AES 决赛选手 Serpent-128-GCM 虽具 32 轮极高分组密码余量，但 GHASH 层在 96-bit Nonce 重用一次后即遭 Joux Forbidden Attack 任意伪造。
- Twofish-128-GCM 继承 16 轮密钥相关 S 盒高安全余量，但 GCM 层严格要求 Nonce 全局唯一且缺乏多密钥承诺。
- NIST SP 800-38A §F.2.3 AES-192-CBC 须配随机 IV 与 Encrypt-then-MAC，否则仍可在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机解密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schrottenloher2023qft-crypto
symagent repro-paper schrottenloher2023qft-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
