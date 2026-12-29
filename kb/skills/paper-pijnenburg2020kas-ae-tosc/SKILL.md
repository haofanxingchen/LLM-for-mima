---
name: paper-pijnenburg2020kas-ae-tosc
description: "Paper reproduction playbook for Jeroen Pijnenburg, Bertram Poettering (2020, pijnenburg2020kas-ae-tosc) - Key Assignment Schemes with Authenticated Encryption, Revisited"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, SM4-SIV, HKDF-SHA3-512, kdf-aead-composition, pijnenburg2020kas-ae-tosc]
---

# 论文复现指南：Key Assignment Schemes with Authenticated Encryption, Revisited（2020）

## 1. 论文信息与边界声明
- **论文**：Jeroen Pijnenburg, Bertram Poettering, *"Key Assignment Schemes with Authenticated Encryption, Revisited"*（IACR ToSC 2020(2)，2020；库内 slug `pijnenburg2020kas-ae-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i2.40-67
- **关联算法**：`aes-gcm`, `sm4-siv`, `hkdf-sha3-512`｜分类：`kdf-aead-composition`。
- **严格边界**：以 HKDF-SHA3-512 派生分层节点密钥并联合 SM4-SIV 实证同级越权节点解密被严格拒绝。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes hierarchical key assignment combined with authenticated encryption and proves domain-separation requirements between derived node keys and AEAD nonces.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_pijnenburg2020kas_ae`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper pijnenburg2020kas-ae-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `derived_node_keys_distinct`: `True`
  - `authorized_node_decrypt_ok`: `True`
  - `unauthorized_sibling_rejected`: `True`

## 4. 复现注意事项与易错陷阱
- SM4-SIV-256（RFC 5297 风格 S2V+CTR）采用 32B 拆分双密钥实现确定性抗 Nonce 重用 AEAD，但需严格保证 K1≠K2 且重复 Nonce 仍会泄露完全相同明文的相等性。
- RFC 5869 + FIPS 202 HKDF-SHA3-512 底层 HMAC 块长等于 SHA3-512 海绵速率 72 字节（非 SHA-512 的 128 字节），空盐值须补零至 64 字节。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper pijnenburg2020kas-ae-tosc
symagent repro-paper pijnenburg2020kas-ae-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
