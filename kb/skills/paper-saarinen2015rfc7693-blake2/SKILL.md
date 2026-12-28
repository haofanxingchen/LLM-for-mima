---
name: paper-saarinen2015rfc7693-blake2
description: "Paper reproduction playbook for Markku-Juhani O. Saarinen, Jean-Philippe Aumasson (2015, saarinen2015rfc7693-blake2) - The BLAKE2 Cryptographic Hash and Message Authentication Code (IETF RFC 7693)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2BP, BLAKE2SP, BLAKE2B, BLAKE2S, 1.3-A, saarinen2015rfc7693-blake2]
---

# 论文复现指南：The BLAKE2 Cryptographic Hash and Message Authentication Code (IETF RFC 7693)（2015）

## 1. 论文信息与边界声明
- **论文**：Markku-Juhani O. Saarinen, Jean-Philippe Aumasson, *"The BLAKE2 Cryptographic Hash and Message Authentication Code (IETF RFC 7693)"*（IETF RFC 7693，2015；库内 slug `saarinen2015rfc7693-blake2`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc7693
- **关联算法**：`blake2bp`, `blake2sp`, `blake2b`, `blake2s`｜分类：`1.3-A`。
- **严格边界**：Verifies RFC 7693 unkeyed vs keyed BLAKE2bp MAC domain separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_saarinen2015rfc7693_blake2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper saarinen2015rfc7693-blake2`）。
- **实测核心指标**：
  - `paper_slug`: `saarinen2015rfc7693-blake2`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 7693 BLAKE2bp unkeyed vs keyed MAC mode separation verified`
  - `metrics`: `{'keyed_differs': True}`

## 4. 复现注意事项与易错陷阱
- BLAKE2bp (RFC 7693) 为 4 路并行树哈希（fanout=4, depth=2, inner_size=64, 128B 轮询条带），末叶节点（offset=3）与深度 1 根节点均须置 last_node=True，结果与串行 BLAKE2b 完全域分离。
- BLAKE2sp (RFC 7693) 为 8 路并行树哈希（fanout=8, depth=2, inner_size=32, 64B 轮询条带），末叶节点（offset=7）与根节点须置 last_node=True，适合 32 位与 8-lane SIMD 平台。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper saarinen2015rfc7693-blake2
symagent repro-paper saarinen2015rfc7693-blake2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
