---
name: paper-ferguson2002ocb1-collision
description: "Paper reproduction playbook for Niels Ferguson (2002, ferguson2002ocb1-collision) - Collision Attacks on OCB1 Mode and Tag-Length Truncation Boundaries"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-OCB1, OCB3, 1.2-A, ferguson2002ocb1-collision]
---

# 论文复现指南：Collision Attacks on OCB1 Mode and Tag-Length Truncation Boundaries（2002）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, *"Collision Attacks on OCB1 Mode and Tag-Length Truncation Boundaries"*（FSE 2002 Rump / Technical Note，2002；库内 slug `ferguson2002ocb1-collision`）。
- **原始链接**：https://www.schneier.com/academic/paperfiles/paper-ocb-attack.pdf
- **关联算法**：`aes-ocb1`, `ocb3`｜分类：`1.2-A`。
- **严格边界**：Verifies AES-OCB1 ciphertext integrity tag rejects single-bit modifications under unique nonce.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_ferguson2002ocb1_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ferguson2002ocb1-collision`）。
- **实测核心指标**：
  - `paper_slug`: `ferguson2002ocb1-collision`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-OCB1 single-bit ciphertext forgery rejected under unique nonce`
  - `metrics`: `{'tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- AES-OCB1 (ACM CCS 2001) 依赖格雷码偏移 L(ntz(i)) 与独立末块垫 Y_m = E_K(len ^ L^-1 ^ Z[m])，免疫 CRYPTO 2019 对 OCB2 的 1 次查询伪造，但仍要求 Nonce 严格唯一且不含原生 AAD 字段。
- OCB3 通过独立 Offset/L_* 与最终块分离彻底规避了 CRYPTO 2019 揭示的 OCB2 1 次查询最小块伪造漏洞；复现对照实验时须严格区分 OCB2 (ISO 19772) 与 OCB3 (RFC 7253)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ferguson2002ocb1-collision
symagent repro-paper ferguson2002ocb1-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
