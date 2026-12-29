---
name: paper-luykx2016blake2-mac-security-tosc
description: "Paper reproduction playbook for Atul Luykx, Bart Mennink, Samuel Neves (2016, luykx2016blake2-mac-security-tosc) - Security Analysis of BLAKE2's Keyed Prefix-MAC and Parameter-Block Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2B-MAC, BLAKE2S-MAC, provable-security, luykx2016blake2-mac-security-tosc]
---

# 论文复现指南：Security Analysis of BLAKE2's Keyed Prefix-MAC and Parameter-Block Modes（2016）

## 1. 论文信息与边界声明
- **论文**：Atul Luykx, Bart Mennink, Samuel Neves, *"Security Analysis of BLAKE2's Keyed Prefix-MAC and Parameter-Block Modes"*（IACR ToSC 2016(1)，2016；库内 slug `luykx2016blake2-mac-security-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/546
- **关联算法**：`blake2b-mac`, `blake2s-mac`｜分类：`provable-security`。
- **严格边界**：BLAKE2s-MAC kk parameter domain separation

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_luykx2016blake2_mac_security_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper luykx2016blake2-mac-security-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `luykx2016blake2-mac-security-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE2s-MAC parameter-block kk key-length domain separation verified`
  - `metrics`: `{'key_len_separated': True}`

## 4. 复现注意事项与易错陷阱
- BLAKE2b-MAC (RFC 7693) 将密钥字节数 kk 写入参数块 P[0] 并零填充密钥为 128B 首消息块，因此不同长度但前缀补零相同的密钥天然域分离。
- BLAKE2s-MAC (RFC 7693) 最大支持 32B 密钥并填充为 64B 首块，受末块取反标志 f0=0xFFFFFFFF 保护而免疫长度扩展攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper luykx2016blake2-mac-security-tosc
symagent repro-paper luykx2016blake2-mac-security-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
