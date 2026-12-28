---
name: paper-lin2017-midori64-mitm
description: "Paper reproduction playbook for Li Lin, Wenling Wu (2017, lin2017midori64-mitm) - Meet-in-the-Middle Attacks on Reduced-Round Midori64"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI, 1.1-E, lin2017midori64-mitm]
---

# 论文复现指南：Meet-in-the-Middle Attacks on Reduced-Round Midori64（2017）

## 1. 论文信息与边界声明
- **论文**：Li Lin, Wenling Wu, *"Meet-in-the-Middle Attacks on Reduced-Round Midori64"*（IACR ToSC 2017(1), pp. 215-239，2017；库内 slug `lin2017midori64-mitm`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2017.i1.215-239
- **关联算法**：`midori`｜分类：`1.1/E`。
- **严格边界**：严格边界：验证 Midori64 16 轮参考实现及 4 位 S 盒差分均匀度（DU=4），不含 12 轮 2^125.5 全密钥空间 MitM 恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes 12/16-round single-key (full key-space, non-weak-key) meet-in-the-middle attacks on Midori64, complementing full-round weak-key invariant attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_527_lin2017_midori64_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper lin2017midori64-mitm`）。
- **实测核心指标**：
  - `midori64_roundtrip_ok`: `True`
  - `midori_sbox_du`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lin2017midori64-mitm
symagent repro-paper lin2017midori64-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
