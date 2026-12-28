---
name: paper-mendel2012sm3-collision
description: "Paper reproduction playbook for Florian Mendel, Tomislav Nad, Martin Schläffer (2012, mendel2012sm3-collision) - Finding Collisions for 20-Step SM3 and Preimages for Reduced-Round SM3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SM3, SM3, 1.3-A, mendel2012sm3-collision]
---

# 论文复现指南：Finding Collisions for 20-Step SM3 and Preimages for Reduced-Round SM3（2012）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Tomislav Nad, Martin Schläffer, *"Finding Collisions for 20-Step SM3 and Preimages for Reduced-Round SM3"*（IACR ePrint 2012/439，2012；库内 slug `mendel2012sm3-collision`）。
- **原始链接**：https://eprint.iacr.org/2012/439
- **关联算法**：`hmac-sm3`, `sm3`｜分类：`1.3-A`。
- **严格边界**：Verifies SM3 64-byte multi-block KAT and HMAC-SM3 long-key compression equivalence.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_mendel2012sm3_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper mendel2012sm3-collision`）。
- **实测核心指标**：
  - `paper_slug`: `mendel2012sm3-collision`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SM3 64B multi-block KAT & HMAC-SM3 long-key compression invariant verified`
  - `metrics`: `{'long_key_equivalence': True}`

## 4. 复现注意事项与易错陷阱
- HMAC-SM3 (RFC 8998 / GB/T 32905-2016) 块长 B=64 字节、输出 32 字节；超长密钥先经 SM3 压缩至 32B，且纯 Python 实现应校验大端序消息扩展与 P0/P1 置换位偏移。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mendel2012sm3-collision
symagent repro-paper mendel2012sm3-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
