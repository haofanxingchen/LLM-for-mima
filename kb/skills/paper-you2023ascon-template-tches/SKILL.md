---
name: paper-you2023ascon-template-tches
description: "Paper reproduction playbook for Shih-Chun You, Markus G. Kuhn, Sumanta Sarkar, Feng Hao (2023, you2023ascon-template-tches) - Low Trace-Count Template Attacks on 32-bit Implementations of ASCON AEAD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ASCON-AEAD128, side-channel-template, you2023ascon-template-tches]
---

# 论文复现指南：Low Trace-Count Template Attacks on 32-bit Implementations of ASCON AEAD（2023）

## 1. 论文信息与边界声明
- **论文**：Shih-Chun You, Markus G. Kuhn, Sumanta Sarkar, Feng Hao, *"Low Trace-Count Template Attacks on 32-bit Implementations of ASCON AEAD"*（IACR TCHES 2023(4)，2023；库内 slug `you2023ascon-template-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i4.344-366
- **关联算法**：`ascon`, `ascon-aead128`｜分类：`side-channel-template`。
- **严格边界**：在 32-bit 无保护 Ascon 模板泄露模型下仅用 33 条曲线 100% 恢复 32-bit 密钥字。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates practical low trace-count template power attacks recovering the 128-bit key from unprotected 32-bit microcontroller implementations of Ascon AEAD.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_you2023ascon_template`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper you2023ascon-template-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `traces_used`: `33`
  - `recovered_k0_hex`: `0xdeadbeef`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper you2023ascon-template-tches
symagent repro-paper you2023ascon-template-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
