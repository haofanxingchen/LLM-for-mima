---
name: paper-babbage2006mickey
description: "Paper reproduction playbook for Steve Babbage, Matthew Dodd (2008, babbage2006mickey) - The MICKEY Stream Ciphers (MICKEY 2.0)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MICKEY, stream-cipher-estream, babbage2006mickey]
---

# 论文复现指南：The MICKEY Stream Ciphers (MICKEY 2.0)（2008）

## 1. 论文信息与边界声明
- **论文**：Steve Babbage, Matthew Dodd, *"The MICKEY Stream Ciphers (MICKEY 2.0)"*（New Stream Cipher Designs — The eSTREAM Finalists (LNCS 4986, pp. 191-209)，2008；库内 slug `babbage2006mickey`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-68351-3_15
- **关联算法**：`mickey`｜分类：`stream-cipher/estream`。
- **严格边界**：MICKEY 2.0 exact verification against eSTREAM official KAT #1 and 1-bit IV flip 100-preclock avalanche audit.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies eSTREAM Hardware Final Portfolio winner MICKEY 2.0, built on two mutually irregularly clocked 100-bit linear (R) and nonlinear (S) feedback shift registers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_babbage2006mickey`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.022s`（命令：`symagent repro-paper babbage2006mickey`）。
- **实测核心指标**：
  - `estream_mickey2_kat_match`: `True`
  - `iv_1bit_flip_avalanche_hamming`: `60`
  - `r_taps_count`: `50`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MICKEY 2.0 的 R/S 寄存器存在不规则时钟控制（control_bit_r / control_bit_s）与非线性反馈掩码 COMP0/COMP1/FB0/FB1，初始化 100 拍预时钟不可省略。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper babbage2006mickey
symagent repro-paper babbage2006mickey --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
