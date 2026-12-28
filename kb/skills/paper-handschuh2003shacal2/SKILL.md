---
name: paper-handschuh2003shacal2
description: "Paper reproduction playbook for Helena Handschuh, David Naccache (2003, handschuh2003shacal2) - SHACAL-2 (NESSIE Selected 256-Bit Block Cipher)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHACAL2, SHA256, block-cipher-arx, handschuh2003shacal2]
---

# 论文复现指南：SHACAL-2 (NESSIE Selected 256-Bit Block Cipher)（2003）

## 1. 论文信息与边界声明
- **论文**：Helena Handschuh, David Naccache, *"SHACAL-2 (NESSIE Selected 256-Bit Block Cipher)"*（NESSIE Portfolio Specification (2003)，2003；库内 slug `handschuh2003shacal2`）。
- **原始链接**：https://www.cosic.esat.kuleuven.be/nessie/reports/phase2/shacal2-spec.pdf
- **关联算法**：`shacal2`, `sha256`｜分类：`block-cipher/arx`。
- **严格边界**：SHACAL-2 64-round bit-exact cross-verification against FIPS 180-4 hashlib.sha256('' & 'abc') compression and exact 64-round decryption.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the NESSIE-selected 256-bit block / 512-bit key / 64-round block cipher SHACAL-2 derived directly from the invertible SHA-256 compression core.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_handschuh2003shacal2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper handschuh2003shacal2`）。
- **实测核心指标**：
  - `matches_sha256_empty`: `True`
  - `matches_sha256_abc`: `True`
  - `invertible_64r_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHACAL-2 将 SHA-256 的 64 步压缩函数转化为 256 位分组 / 512 位密钥分组密码，须区分相关密钥矩形（44 步）与单密钥不可区分/回旋镖界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper handschuh2003shacal2
symagent repro-paper handschuh2003shacal2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`
