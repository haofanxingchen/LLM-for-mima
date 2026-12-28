---
name: paper-cui2016-lblock-24r
description: "Paper reproduction playbook for Ting Cui, Chenhui Jin, Keting Jia (2016, cui2016lblock-24r) - Integral Cryptanalysis of Reduced-Round LBlock"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LBLOCK, 1.1-D, cui2016lblock-24r]
---

# 论文复现指南：Integral Cryptanalysis of Reduced-Round LBlock（2016）

## 1. 论文信息与边界声明
- **论文**：Ting Cui, Chenhui Jin, Keting Jia, *"Integral Cryptanalysis of Reduced-Round LBlock"*（Science China Information Sciences 59(3), 2016，2016；库内 slug `cui2016lblock-24r`）。
- **原始链接**：https://doi.org/10.1007/s11432-015-5312-z
- **关联算法**：`lblock`｜分类：`1.1/D`。
- **严格边界**：严格边界：验证 LBlock-80 32 轮参考实现双向一致性，不含 24 轮 2^75 积分密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines a 17-round integral distinguisher with subkey bridging relations to achieve a 24/32-round single-key recovery attack on LBlock.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_524_cui2016_lblock_24r`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cui2016lblock-24r`）。
- **实测核心指标**：
  - `lblock_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cui2016lblock-24r
symagent repro-paper cui2016lblock-24r --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
