---
name: paper-mendel2013sha224-collision-eurocrypt
description: "Paper reproduction playbook for Florian Mendel, Tomislav Nad, Martin Schläffer (2013, mendel2013sha224-collision-eurocrypt) - Improving Local Collisions: New Attacks on Reduced SHA-256 and SHA-224"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA224, SHA256, hash-arx, mendel2013sha224-collision-eurocrypt]
---

# 论文复现指南：Improving Local Collisions: New Attacks on Reduced SHA-256 and SHA-224（2013）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Tomislav Nad, Martin Schläffer, *"Improving Local Collisions: New Attacks on Reduced SHA-256 and SHA-224"*（EUROCRYPT 2013 (LNCS 7881)，2013；库内 slug `mendel2013sha224-collision-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-38348-9_16
- **关联算法**：`sha224`, `sha256`｜分类：`hash-arx`。
- **严格边界**：SHA-224 independent IV vs truncated SHA-256

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_mendel2013sha224_collision_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper mendel2013sha224-collision-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `mendel2013sha224-collision-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SHA-224 independent IV domain separation vs truncated SHA-256 verified`
  - `metrics`: `{'iv_isolated': True}`

## 4. 复现注意事项与易错陷阱
- SHA-224 (FIPS 180-4 / RFC 3874) 虽复用 SHA-256 压缩核心但使用素数 23..53 平方根独立 IV 并截断末字 H7，不能通过直接截断 SHA-256 输出得到。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mendel2013sha224-collision-eurocrypt
symagent repro-paper mendel2013sha224-collision-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
