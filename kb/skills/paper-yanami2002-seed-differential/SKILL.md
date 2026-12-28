---
name: paper-yanami2002-seed-differential
description: "Paper reproduction playbook for Hitoshi Yanami, Takeshi Shimoyama (2002, yanami2002seed-differential) - Differential Cryptanalysis of a Reduced-Round SEED"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SEED, 1.1-A, yanami2002seed-differential]
---

# 论文复现指南：Differential Cryptanalysis of a Reduced-Round SEED（2002）

## 1. 论文信息与边界声明
- **论文**：Hitoshi Yanami, Takeshi Shimoyama, *"Differential Cryptanalysis of a Reduced-Round SEED"*（SAC 2002 (LNCS 2595, pp. 186-198)，2002；库内 slug `yanami2002seed-differential`）。
- **原始链接**：https://doi.org/10.1007/3-540-36492-7_14
- **关联算法**：`seed`｜分类：`1.1/A`。
- **严格边界**：严格边界：验证 SEED-128 16 轮参考实现双向加解密一致性，不含 8 轮 2^124 差分密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs a 7-round differential characteristic for the Korean standard 16-round block cipher SEED and mounts an 8/16-round single-key differential attack (later extended to 9–10r impossible differential).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_534_yanami2002_seed`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper yanami2002seed-differential`）。
- **实测核心指标**：
  - `seed128_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yanami2002seed-differential
symagent repro-paper yanami2002seed-differential --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
