---
name: paper-wang2013sm3-boomerang
description: "Paper reproduction playbook for Gaoli Wang, Yanzhao Shen (2013, wang2013sm3-boomerang) - Cryptanalysis of Reduced-Round SM3 Hash Function via Boomerang and Differential Paths"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SM3, SM3, 1.3-A, wang2013sm3-boomerang]
---

# 论文复现指南：Cryptanalysis of Reduced-Round SM3 Hash Function via Boomerang and Differential Paths（2013）

## 1. 论文信息与边界声明
- **论文**：Gaoli Wang, Yanzhao Shen, *"Cryptanalysis of Reduced-Round SM3 Hash Function via Boomerang and Differential Paths"*（ACISP 2013 / LNCS 7959，2013；库内 slug `wang2013sm3-boomerang`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-38348-9_14
- **关联算法**：`hmac-sm3`, `sm3`｜分类：`1.3-A`。
- **严格边界**：Verifies pure-Python GB/T 32905-2016 SM3 Appendix A KAT and full-64-step avalanche diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_wang2013sm3_boomerang`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper wang2013sm3-boomerang`）。
- **实测核心指标**：
  - `paper_slug`: `wang2013sm3-boomerang`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `GB/T 32905-2016 SM3 Appendix A KAT & full-64-step avalanche verified`
  - `metrics`: `{'avalanche_bits_256': 127}`

## 4. 复现注意事项与易错陷阱
- HMAC-SM3 (RFC 8998 / GB/T 32905-2016) 块长 B=64 字节、输出 32 字节；超长密钥先经 SM3 压缩至 32B，且纯 Python 实现应校验大端序消息扩展与 P0/P1 置换位偏移。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2013sm3-boomerang
symagent repro-paper wang2013sm3-boomerang --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
