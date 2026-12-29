---
name: paper-chakraborty2020sponge-ae-tosc
description: "Paper reproduction playbook for Bishwajit Chakraborty, Ashwin Jha, Mridul Nandi (2020, chakraborty2020sponge-ae-tosc) - On the Security of Sponge-Type Authenticated Encryption Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ASCON-AEAD128, XOODYAK-AEAD, PHOTON-BEETLE, sponge-aead-bounds, chakraborty2020sponge-ae-tosc]
---

# 论文复现指南：On the Security of Sponge-Type Authenticated Encryption Modes（2020）

## 1. 论文信息与边界声明
- **论文**：Bishwajit Chakraborty, Ashwin Jha, Mridul Nandi, *"On the Security of Sponge-Type Authenticated Encryption Modes"*（IACR ToSC 2020(2)，2020；库内 slug `chakraborty2020sponge-ae-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i2.93-119
- **关联算法**：`ascon`, `ascon-aead128`, `xoodyak-aead`, `photon-beetle`｜分类：`sponge-aead-bounds`。
- **严格边界**：实测 SP 800-232 Ascon-AEAD128 双工海绵 AAD 密文耦合与单比特明文改动对 128-bit 标签的完全雪崩。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Provides unified multi-user and nonce-respecting/misuse security bounds for duplex sponge AEAD modes (MonkeyDuplex, Beetle, Ascon-style keyed initialization and finalization).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_chakraborty2020sponge_ae`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper chakraborty2020sponge-ae-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aad_affects_duplex_ciphertext`: `True`
  - `aad_affects_tag`: `True`
  - `pt_1bit_tag_avalanche_hd`: `57`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- Xoodyak-AEAD (NIST LWC Finalist) 在密钥 Cyclist 模式下吸收速率 R_kin=44B、加解密速率 R_kout=24B，且 AbsorbKey(0x02)/Absorb(0x03)/Crypt(0x80)/SqueezeTag(0x40) 域字节不可省略或错位。
- PHOTON-Beetle-AEAD[128] 底层 PHOTON_256 为 8×8 半字节矩阵乘 GF(16) MDS（模 x^4+x+1），且空 AD/空明文时域分隔常量 c0=1、反馈函数 rho 与普通海绵吸收不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chakraborty2020sponge-ae-tosc
symagent repro-paper chakraborty2020sponge-ae-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
