---
name: paper-vanhoef2015-rc4-nomore
description: "Paper reproduction playbook for Mathy Vanhoef, Frank Piessens (2015, vanhoef2015rc4-nomore) - All Your Biases Belong to Us: Breaking RC4 in WPA-TKIP and TLS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RC4, 1.1-H, vanhoef2015rc4-nomore]
---

# 论文复现指南：All Your Biases Belong to Us: Breaking RC4 in WPA-TKIP and TLS（2015）

## 1. 论文信息与边界声明
- **论文**：Mathy Vanhoef, Frank Piessens, *"All Your Biases Belong to Us: Breaking RC4 in WPA-TKIP and TLS"*（USENIX Security 2015 (pp. 97-112)，2015；库内 slug `vanhoef2015rc4-nomore`）。
- **原始链接**：https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/vanhoef
- **关联算法**：`rc4`｜分类：`1.1/H`。
- **严格边界**：严格边界：验证 RFC 6229 RC4-128 官方向量与 12,288 个随机密钥上的首字节流统计偏差，不含完整 TLS/WPA-TKIP 协议重放抓取。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Discovers new RC4 keystream biases and executes the practical NOMORE attack recovering arbitrary HTTP cookies in TLS (~52 hours) and decrypting WPA-TKIP packets in minutes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_515_vanhoef2015_rc4_nomore`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.979s`（命令：`symagent repro-paper vanhoef2015rc4-nomore`）。
- **实测核心指标**：
  - `rc4_128_kat_ok`: `True`
  - `samples`: `12288`
  - `z2_zero_count`: `89`
  - `expected_uniform`: `48.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- RC4 第 2 字节全零偏差（P(Z_2=0)≈2/256）需要数千至数万随机密钥统计才显著显现，单密钥长流实验需区分单字节首部偏差与双字节 Fluhrer-McGrew/ABSAB 偏差。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper vanhoef2015rc4-nomore
symagent repro-paper vanhoef2015rc4-nomore --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
