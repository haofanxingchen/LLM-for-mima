---
name: paper-li2016-aes256-10r-mitm
description: "Paper reproduction playbook for Rongjia Li, Chenhui Jin (2016, li2016aes256-10r-mitm) - Meet-in-the-Middle Attacks on 10-Round AES-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-E, li2016aes256-10r-mitm]
---

# 论文复现指南：Meet-in-the-Middle Attacks on 10-Round AES-256（2016）

## 1. 论文信息与边界声明
- **论文**：Rongjia Li, Chenhui Jin, *"Meet-in-the-Middle Attacks on 10-Round AES-256"*（Designs, Codes and Cryptography 80(3), pp. 459-471 (2016)，2016；库内 slug `li2016aes256-10r-mitm`）。
- **原始链接**：https://doi.org/10.1007/s10623-015-0113-3
- **关联算法**：`aes`｜分类：`1.1/E`。
- **严格边界**：严格边界：验证 AES 4 轮宽轨迹最小活跃 S 盒精确下界（25 个），不含 10 轮 AES-256 2^253 单密钥 MitM 恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends single-key Demirci-Selçuk meet-in-the-middle cryptanalysis to 10 out of 14 rounds of AES-256 with data 2^111, time 2^253, and memory 2^211.2.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_523_li2016_aes256_10r_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.07s`（命令：`symagent repro-paper li2016aes256-10r-mitm`）。
- **实测核心指标**：
  - `aes_4r_min_active_sboxes`: `25`
  - `aes_4r_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2016aes256-10r-mitm
symagent repro-paper li2016aes256-10r-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
