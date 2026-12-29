---
name: paper-dworkin2025sp80038gr1-ff1
description: "Paper reproduction playbook for Morris Dworkin, Nicky Mouha (2025, dworkin2025sp80038gr1-ff1) - NIST SP 800-38G Rev. 1 (2PD): Format-Preserving Encryption Standard (FF1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES, fpe-standard, dworkin2025sp80038gr1-ff1]
---

# 论文复现指南：NIST SP 800-38G Rev. 1 (2PD): Format-Preserving Encryption Standard (FF1)（2025）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, Nicky Mouha, *"NIST SP 800-38G Rev. 1 (2PD): Format-Preserving Encryption Standard (FF1)"*（NIST Special Publication 800-38G Rev. 1 (2PD)，2025；库内 slug `dworkin2025sp80038gr1-ff1`）。
- **原始链接**：https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd
- **关联算法**：`aes-ff1`, `aes`｜分类：`fpe-standard`。
- **严格边界**：全量验证 NIST SP 800-38G Rev.1（2025）FF1 官方向量与 16 位银行卡号格式保留加密往返。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Second Public Draft (Feb 2025) of NIST SP 800-38G Rev. 1 removing FF3/FF3-1 after Durak-Vaudenay and Beyne attacks and retaining AES-FF1 with radix^minlen >= 10^6 as the sole NIST-approved FPE mode.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_dworkin2025sp80038gr1_ff1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dworkin2025sp80038gr1-ff1`）。
- **实测核心指标**：
  - `paper_slug`: `dworkin2025sp80038gr1-ff1`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-38G Rev. 1 (Feb 2025) FF1 Samples 1-2 & 16-digit PAN encryption verified bit-exact`
  - `metrics`: `{'sample1_ok': True, 'sample2_ok': True, 'enc_pan': '7374786729558046'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2025sp80038gr1-ff1
symagent repro-paper dworkin2025sp80038gr1-ff1 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
