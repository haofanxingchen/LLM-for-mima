---
name: paper-poettering2019ocb2-plaintext
description: "Paper reproduction playbook for Bertram Poettering (2019, poettering2019ocb2-plaintext) - Breaking OCB2 Plaintext Confidentiality and Chosen-Ciphertext Security"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-OCB2, HMAC-SHA512, 1.3-K, poettering2019ocb2-plaintext]
---

# 论文复现指南：Breaking OCB2 Plaintext Confidentiality and Chosen-Ciphertext Security（2019）

## 1. 论文信息与边界声明
- **论文**：Bertram Poettering, *"Breaking OCB2 Plaintext Confidentiality and Chosen-Ciphertext Security"*（IACR ToSC 2019，2019；库内 slug `poettering2019ocb2-plaintext`）。
- **原始链接**：https://eprint.iacr.org/2018/1090
- **关联算法**：`aes-ocb2`, `hmac-sha512`｜分类：`1.3-K`。
- **严格边界**：Executes live 1-query CRYPTO 2019 universal forgery against ISO 19772 OCB2 and verifies RFC 4231 HMAC-SHA-512.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends the CRYPTO 2019 minimal forgery on ISO 19772 OCB2 into full plaintext recovery and universal forgery across arbitrary message lengths.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_poettering2019ocb2_plaintext`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper poettering2019ocb2-plaintext`）。
- **实测核心指标**：
  - `ocb2_1query_forgery`: `True`
  - `forged_tag`: `ded2d7461760676785bb4400ac5f0438`
  - `hmac_sha512_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- OCB2 (ISO/IEC 19772) 因将 L 与末块偏移量线性耦合存在 Inoue-Iwata-Minematsu-Poettering (CRYPTO 2019) 的 1 次查询最小伪造漏洞，严禁生产部署，必须迁移至 OCB3 (RFC 7253)。
- HMAC-SHA-512 块长 B=128 字节（非 SHA-256 的 64 字节）；密钥长度超 128 字节须先经 SHA-512 压缩再零填充至 128 字节，内外填充常数仍为 0x36/0x5c。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper poettering2019ocb2-plaintext
symagent repro-paper poettering2019ocb2-plaintext --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
