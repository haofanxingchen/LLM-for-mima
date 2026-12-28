---
name: paper-bertoni2011sponge-duplex
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche (2011, bertoni2011sponge-duplex) - Duplexing the Sponge: Single-Pass Authenticated Hashing and Keyed Sponge MACs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA3, SHA3, KMAC, 1.2-B, bertoni2011sponge-duplex]
---

# 论文复现指南：Duplexing the Sponge: Single-Pass Authenticated Hashing and Keyed Sponge MACs（2011）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche, *"Duplexing the Sponge: Single-Pass Authenticated Hashing and Keyed Sponge MACs"*（SAC 2011 (LNCS 7118)，2011；库内 slug `bertoni2011sponge-duplex`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-28496-0_19
- **关联算法**：`hmac-sha3`, `sha3`, `kmac`｜分类：`1.2-B`。
- **严格边界**：Verifies HMAC-SHA3-256 (r=136B) and HMAC-SHA3-512 (r=72B) sponge rates bit-exact against stdlib hmac.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_bertoni2011sponge_duplex`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bertoni2011sponge-duplex`）。
- **实测核心指标**：
  - `paper_slug`: `bertoni2011sponge-duplex`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HMAC-SHA3-256 (r=136B) & HMAC-SHA3-512 (r=72B) sponge rates verified`
  - `metrics`: `{'rate_256_bytes': 136, 'rate_512_bytes': 72}`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA3-256 与 HMAC-SHA3-512 的块长分别等于海绵速率 136 字节与 72 字节（非传统 64/128 字节）；若使用错误块长将导致与 FIPS 198-1 / stdlib hmac 结果完全失配。
- KMAC128/256 基于 cSHAKE 以 N='KMAC' 构造，且在消息尾部必须附加 right_encode(L) 防止不同输出长度间的前缀碰撞（XOF 模式则附加 right_encode(0)）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bertoni2011sponge-duplex
symagent repro-paper bertoni2011sponge-duplex --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
