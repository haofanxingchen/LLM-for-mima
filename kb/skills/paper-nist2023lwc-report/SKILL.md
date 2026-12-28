---
name: paper-nist2023lwc-report
description: "Paper reproduction playbook for Meltem Sönmez Turan, Kerry McKay, Donghoon Chang, Jinkeon Kang, John Kelsey (2023, nist2023lwc-report) - Status Report on the Final Round of the NIST Lightweight Cryptography Standardization Process (NISTIR 8454)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ELEPHANT, GIFT-COFB, GRAIN-128AEAD, ISAP, PHOTON-BEETLE, ROMULUS, SPARKLE, TINYJAMBU, XOODYAK, survey-nist-lwc, nist2023lwc-report]
---

# 论文复现指南：Status Report on the Final Round of the NIST Lightweight Cryptography Standardization Process (NISTIR 8454)（2023）

## 1. 论文信息与边界声明
- **论文**：Meltem Sönmez Turan, Kerry McKay, Donghoon Chang, Jinkeon Kang, John Kelsey, *"Status Report on the Final Round of the NIST Lightweight Cryptography Standardization Process (NISTIR 8454)"*（NIST Internal Report 8454 (2023)，2023；库内 slug `nist2023lwc-report`）。
- **原始链接**：https://doi.org/10.6028/NIST.IR.8454
- **关联算法**：`ascon`, `elephant`, `gift-cofb`, `grain-128aead`, `isap`, `photon-beetle`, `romulus`, `sparkle`, `tinyjambu`, `xoodyak`｜分类：`survey/nist-lwc`。
- **严格边界**：Live verification that all 10 NIST LWC Finalists are implemented and active in SymAgent.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Official NIST final-round evaluation report comparing security margins, cryptanalysis, side-channel resistance, and hardware/software benchmarks across all 10 NIST LWC finalists leading to Ascon's selection.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_nist2023lwc_report`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper nist2023lwc-report`）。
- **实测核心指标**：
  - `nist_lwc_10_finalists`: `['ascon', 'elephant', 'gift-cofb', 'grain-128aead', 'isap', 'photon-beetle', 'romulus', 'sparkle', 'tinyjambu', 'xoodyak']`
  - `coverage_count`: `10`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Elephant-160 v2 Dumbo 的掩码更新使用特定 20 字节 LFSR (phi_1)，明文加密与 AD/CT 认证采用 Encrypt-then-MAC 并行结构且需对末块填充 0x01。
- ISAP-A-128a 使用逐比特海绵重密钥化（ISAP-RK，每比特 1 轮 Ascon-p）限制单次会话密钥数据量以抗 DPA/故障攻击；不能直接把标准多数据块 Ascon 攻击搬运到 ISAP。
- PHOTON-Beetle-AEAD[128] 底层 PHOTON_256 为 8×8 半字节矩阵乘 GF(16) MDS（模 x^4+x+1），且空 AD/空明文时域分隔常量 c0=1、反馈函数 rho 与普通海绵吸收不同。
- Romulus-N 底层为 40 轮 Skinny-128-384+（非 56 轮原版 Skinny-128-384），且使用 56 位 LFSR 块计数器与 rho 双射反馈；TK3 抵消性质仅在相关调柄密钥模型成立。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nist2023lwc-report
symagent repro-paper nist2023lwc-report --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
