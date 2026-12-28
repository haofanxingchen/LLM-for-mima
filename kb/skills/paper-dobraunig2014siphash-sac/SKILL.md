---
name: paper-dobraunig2014siphash-sac
description: "Paper reproduction playbook for Christoph Dobraunig, Florian Mendel, Martin Schläffer (2014, dobraunig2014siphash-sac) - Differential Cryptanalysis of SipHash and SipHash-4-8"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-4-8, SIPHASH, SIPHASH-1-3, mac-arx, dobraunig2014siphash-sac]
---

# 论文复现指南：Differential Cryptanalysis of SipHash and SipHash-4-8（2014）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Florian Mendel, Martin Schläffer, *"Differential Cryptanalysis of SipHash and SipHash-4-8"*（SAC 2014 (LNCS 8781)，2014；库内 slug `dobraunig2014siphash-sac`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-13051-4_10
- **关联算法**：`siphash-4-8`, `siphash`, `siphash-1-3`｜分类：`mac-arx`。
- **严格边界**：SipHash-4-8 MSB differential avalanche verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_dobraunig2014siphash_sac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2014siphash-sac`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2014siphash-sac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-4-8 MSB message-difference avalanche verified`
  - `metrics`: `{'tag0': '640cde74b926c33e', 'hd_64': 33}`

## 4. 复现注意事项与易错陷阱
- SipHash-4-8 (INDOCRYPT 2012) 为 c=4/d=8 保守短消息 PRF，末块高位字节须编码 len(msg) mod 256 且终结前须对 v2 异或 0xff，输出 64-bit 小端认证标签。
- SipHash-1-3 每 8 字节消息块仅执行 1 轮压缩 SipRound、末态执行 3 轮终止 SipRound，末块高位字节须准确编码 len(msg) mod 256，输出为 64-bit 小端标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2014siphash-sac
symagent repro-paper dobraunig2014siphash-sac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
