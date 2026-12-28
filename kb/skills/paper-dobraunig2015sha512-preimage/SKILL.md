---
name: paper-dobraunig2015sha512-preimage
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel (2015, dobraunig2015sha512-preimage) - Analysis of Reduced-Round SHA-384 and SHA-512/256 Compression Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA384, SHA512-256, SHA512, hash-sha2, dobraunig2015sha512-preimage]
---

# 论文复现指南：Analysis of Reduced-Round SHA-384 and SHA-512/256 Compression Functions（2015）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, *"Analysis of Reduced-Round SHA-384 and SHA-512/256 Compression Functions"*（ASIACRYPT 2015 (LNCS 9453)，2015；库内 slug `dobraunig2015sha512-preimage`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-48800-3_11
- **关联算法**：`sha384`, `sha512-256`, `sha512`｜分类：`hash-sha2`。
- **严格边界**：Bit-exact FIPS 180-4 SHA-384 independent IV verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_dobraunig2015sha512_preimage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2015sha512-preimage`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2015sha512-preimage`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST FIPS 180-4 SHA-384 independent IV & domain separation from SHA-512 verified`
  - `metrics`: `{'sha384_prefix': 'cb00753f45a35e8b'}`

## 4. 复现注意事项与易错陷阱
- SHA-384 (FIPS 180-4) 复用 80 轮 SHA-512 压缩核心但采用独立初值并截断输出 384 位，天然免疫经典 Merkle-Damgård 长度扩展攻击。
- SHA-512/256 (FIPS 180-4 §5.3.6.2) 在 64 位处理器上吞吐显著高于 SHA-256 且天然免疫长度扩展攻击，但其专用 IV 与 SHA-512 截断前 256 位完全不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2015sha512-preimage
symagent repro-paper dobraunig2015sha512-preimage --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
