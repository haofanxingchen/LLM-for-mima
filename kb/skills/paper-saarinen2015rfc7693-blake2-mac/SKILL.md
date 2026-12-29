---
name: paper-saarinen2015rfc7693-blake2-mac
description: "Paper reproduction playbook for Markku-Juhani O. Saarinen, Jean-Philippe Aumasson (2015, saarinen2015rfc7693-blake2-mac) - The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693 Keyed Modes)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2B-MAC, BLAKE2S-MAC, mac-mode, saarinen2015rfc7693-blake2-mac]
---

# 论文复现指南：The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693 Keyed Modes)（2015）

## 1. 论文信息与边界声明
- **论文**：Markku-Juhani O. Saarinen, Jean-Philippe Aumasson, *"The BLAKE2 Cryptographic Hash and Message Authentication Code (RFC 7693 Keyed Modes)"*（IETF RFC 7693 §2.5，2015；库内 slug `saarinen2015rfc7693-blake2-mac`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc7693#section-2.5
- **关联算法**：`blake2b-mac`, `blake2s-mac`｜分类：`mac-mode`。
- **严格边界**：RFC 7693 BLAKE2b/s-MAC hashlib cross-check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_saarinen2015rfc7693_blake2_mac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper saarinen2015rfc7693-blake2-mac`）。
- **实测核心指标**：
  - `paper_slug`: `saarinen2015rfc7693-blake2-mac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 7693 BLAKE2b-MAC & BLAKE2s-MAC cross-verified bit-exact against hashlib`
  - `metrics`: `{'verified_both': True}`

## 4. 复现注意事项与易错陷阱
- BLAKE2b-MAC (RFC 7693) 将密钥字节数 kk 写入参数块 P[0] 并零填充密钥为 128B 首消息块，因此不同长度但前缀补零相同的密钥天然域分离。
- BLAKE2s-MAC (RFC 7693) 最大支持 32B 密钥并填充为 64B 首块，受末块取反标志 f0=0xFFFFFFFF 保护而免疫长度扩展攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper saarinen2015rfc7693-blake2-mac
symagent repro-paper saarinen2015rfc7693-blake2-mac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
