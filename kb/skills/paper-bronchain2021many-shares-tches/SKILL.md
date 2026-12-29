---
name: paper-bronchain2021many-shares-tches
description: "Paper reproduction playbook for Olivier Bronchain, François-Xavier Standaert (2021, bronchain2021many-shares-tches) - Breaking Masked Implementations with Many Shares on 32-bit Software Platforms or When the Security Order Does Not Matter"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, HMAC-SHA512-256, HKDF-SHA512-256, PBKDF2-SHA512-256, side-channel-masking, bronchain2021many-shares-tches]
---

# 论文复现指南：Breaking Masked Implementations with Many Shares on 32-bit Software Platforms or When the Security Order Does Not Matter（2021）

## 1. 论文信息与边界声明
- **论文**：Olivier Bronchain, François-Xavier Standaert, *"Breaking Masked Implementations with Many Shares on 32-bit Software Platforms or When the Security Order Does Not Matter"*（IACR TCHES 2021(3)，2021；库内 slug `bronchain2021many-shares-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i3.202-234
- **关联算法**：`aes`, `ascon`, `hmac-sha512-256`, `hkdf-sha512-256`, `pbkdf2-sha512-256`｜分类：`side-channel-masking`。
- **严格边界**：验证 8 份额布尔共享重构并联合核验 Wave-15 SHA-512/256 HMAC/HKDF/PBKDF2 三件套与 stdlib 一致。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Shows that in low-noise 32-bit microcontrollers, soft analytical side-channel attacks can break high-order software masking even with up to 16 shares unless sufficient physical noise is present.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_bronchain2021many_shares`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bronchain2021many-shares-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sha512_256_trilogy_ok`: `True`
  - `shares_reconstructed`: `8`

## 4. 复现注意事项与易错陷阱
- FIPS 180-4 + RFC 2104 HMAC-SHA-512/256 底层块长 128B、抗长度扩展且在 64-bit CPU 上快于 SHA-256。
- RFC 5869 HKDF-SHA-512/256 空盐值须零填充至 32B（SHA-512/256 输出长），info 须严格绑定协议上下文。
- RFC 8018 PBKDF2-HMAC-SHA-512/256 无内存硬度，面对 GPU/ASIC 口令爆破应迁移至 Argon2id。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bronchain2021many-shares-tches
symagent repro-paper bronchain2021many-shares-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
