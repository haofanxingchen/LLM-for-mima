---
name: paper-choi2024tweak-prf-tosc
description: "Paper reproduction playbook for Wonseok Choi, Jooyoung Lee, Yeongmin Lee (2024, choi2024tweak-prf-tosc) - Building PRFs from TPRPs: Beyond the Block and the Tweak Length Bounds"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-256-CMAC, DEOXYS-BC, SKINNY, prf-bounds, choi2024tweak-prf-tosc]
---

# 论文复现指南：Building PRFs from TPRPs: Beyond the Block and the Tweak Length Bounds（2024）

## 1. 论文信息与边界声明
- **论文**：Wonseok Choi, Jooyoung Lee, Yeongmin Lee, *"Building PRFs from TPRPs: Beyond the Block and the Tweak Length Bounds"*（IACR ToSC 2024(1)，2024；库内 slug `choi2024tweak-prf-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.35-70
- **关联算法**：`aes-256-cmac`, `deoxys-bc`, `skinny`｜分类：`prf-bounds`。
- **严格边界**：逐比特命中 NIST SP 800-38B §D.3 Example 9 & 10 AES-256-CMAC 官方向量。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs tweakable-PRP-based pseudorandom functions achieving beyond-birthday security surpassing both the block length and tweak length barriers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_choi2024tweak_prf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper choi2024tweak-prf-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_cmac_sp80038b_ex9_10_exact`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38B §D.3 AES-256-CMAC 虽具 256-bit 密钥冗余，但内部链状态仍为 128-bit，在 2^64 块处触发经典内部碰撞边界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper choi2024tweak-prf-tosc
symagent repro-paper choi2024tweak-prf-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
