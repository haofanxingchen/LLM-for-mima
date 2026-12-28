---
name: paper-gazi2016hmac-exact
description: "Paper reproduction playbook for Peter Gaži, Krzysztof Pietrzak, Stefano Tessaro (2016, gazi2016hmac-exact) - Exact PRF-Security of NMAC and HMAC Under Multi-User and Keyed-Sponge Settings"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA3, HMAC-SM3, HMAC-SHA512, 1.2-B, gazi2016hmac-exact]
---

# 论文复现指南：Exact PRF-Security of NMAC and HMAC Under Multi-User and Keyed-Sponge Settings（2016）

## 1. 论文信息与边界声明
- **论文**：Peter Gaži, Krzysztof Pietrzak, Stefano Tessaro, *"Exact PRF-Security of NMAC and HMAC Under Multi-User and Keyed-Sponge Settings"*（CRYPTO 2016 (LNCS 9814)，2016；库内 slug `gazi2016hmac-exact`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-53018-4_4
- **关联算法**：`hmac-sha3`, `hmac-sm3`, `hmac-sha512`｜分类：`1.2-B`。
- **严格边界**：Verifies 16-user independent-key PRF tag separation on HMAC-SHA3.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_gazi2016hmac_exact`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper gazi2016hmac-exact`）。
- **实测核心指标**：
  - `paper_slug`: `gazi2016hmac-exact`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HMAC-SHA3 16-user distinct-key PRF separation verified`
  - `metrics`: `{'users_tested': 16, 'collisions': 0}`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA3-256 与 HMAC-SHA3-512 的块长分别等于海绵速率 136 字节与 72 字节（非传统 64/128 字节）；若使用错误块长将导致与 FIPS 198-1 / stdlib hmac 结果完全失配。
- HMAC-SM3 (RFC 8998 / GB/T 32905-2016) 块长 B=64 字节、输出 32 字节；超长密钥先经 SM3 压缩至 32B，且纯 Python 实现应校验大端序消息扩展与 P0/P1 置换位偏移。
- HMAC-SHA-512 块长 B=128 字节（非 SHA-256 的 64 字节）；密钥长度超 128 字节须先经 SHA-512 压缩再零填充至 128 字节，内外填充常数仍为 0x36/0x5c。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gazi2016hmac-exact
symagent repro-paper gazi2016hmac-exact --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
