---
name: paper-rogaway2001ocb1-ccs
description: "Paper reproduction playbook for Phillip Rogaway, Mihir Bellare, John Black, Ted Krovetz (2001, rogaway2001ocb1-ccs) - OCB: A Block-Cipher Mode of Operation for Efficient Authenticated Encryption (OCB1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-OCB1, AES-OCB2, OCB3, 1.2-A, rogaway2001ocb1-ccs]
---

# 论文复现指南：OCB: A Block-Cipher Mode of Operation for Efficient Authenticated Encryption (OCB1)（2001）

## 1. 论文信息与边界声明
- **论文**：Phillip Rogaway, Mihir Bellare, John Black, Ted Krovetz, *"OCB: A Block-Cipher Mode of Operation for Efficient Authenticated Encryption (OCB1)"*（ACM CCS 2001，2001；库内 slug `rogaway2001ocb1-ccs`）。
- **原始链接**：https://doi.org/10.1145/501983.502011
- **关联算法**：`aes-ocb1`, `aes-ocb2`, `ocb3`｜分类：`1.2-A`。
- **严格边界**：Verifies ACM CCS 2001 AES-OCB1 Gray-code offset AEAD across aligned and non-aligned lengths.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_rogaway2001ocb1_ccs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper rogaway2001ocb1-ccs`）。
- **实测核心指标**：
  - `paper_slug`: `rogaway2001ocb1-ccs`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ACM CCS 2001 AES-OCB1 Gray-code offset AEAD verified across 0..32B lengths`
  - `metrics`: `{'lengths_verified': [0, 7, 16, 23, 32]}`

## 4. 复现注意事项与易错陷阱
- AES-OCB1 (ACM CCS 2001) 依赖格雷码偏移 L(ntz(i)) 与独立末块垫 Y_m = E_K(len ^ L^-1 ^ Z[m])，免疫 CRYPTO 2019 对 OCB2 的 1 次查询伪造，但仍要求 Nonce 严格唯一且不含原生 AAD 字段。
- OCB2 (ISO/IEC 19772) 因将 L 与末块偏移量线性耦合存在 Inoue-Iwata-Minematsu-Poettering (CRYPTO 2019) 的 1 次查询最小伪造漏洞，严禁生产部署，必须迁移至 OCB3 (RFC 7253)。
- OCB3 通过独立 Offset/L_* 与最终块分离彻底规避了 CRYPTO 2019 揭示的 OCB2 1 次查询最小块伪造漏洞；复现对照实验时须严格区分 OCB2 (ISO 19772) 与 OCB3 (RFC 7253)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rogaway2001ocb1-ccs
symagent repro-paper rogaway2001ocb1-ccs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
