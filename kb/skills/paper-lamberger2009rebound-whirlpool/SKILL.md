---
name: paper-lamberger2009rebound-whirlpool
description: "Paper reproduction playbook for Mario Lamberger, Florian Mendel, Christian Rechberger, Vincent Rijmen, Martin Schläffer (2009, lamberger2009rebound-whirlpool) - Rebound Distinguishers: Results on the Full Whirlpool Compression Function"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, WHIRLPOOL, rebound-hash, lamberger2009rebound-whirlpool]
---

# 论文复现指南：Rebound Distinguishers: Results on the Full Whirlpool Compression Function（2009）

## 1. 论文信息与边界声明
- **论文**：Mario Lamberger, Florian Mendel, Christian Rechberger, Vincent Rijmen, Martin Schläffer, *"Rebound Distinguishers: Results on the Full Whirlpool Compression Function"*（ASIACRYPT 2009 (LNCS 5912, pp. 126-143)，2009；库内 slug `lamberger2009rebound-whirlpool`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-10366-7_8
- **关联算法**：`whirlpool`｜分类：`rebound/hash`。
- **严格边界**：Whirlpool 6-round Rebound degree-of-freedom / outbound probability model and concrete inbound starting-pair verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends the rebound attack with multiple inbound phases to construct the first full 10-round distinguisher on the Whirlpool compression function and 7.5-round semi-free-start collisions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_lamberger2009rebound_whirlpool`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper lamberger2009rebound-whirlpool`）。
- **实测核心指标**：
  - `cipher`: `whirlpool`
  - `total_rounds_analyzed`: `6`
  - `inbound_dof_bits`: `None`
  - `outbound_prob_log2`: `-112.0`
  - `concrete_inbound_pair_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lamberger2009rebound-whirlpool
symagent repro-paper lamberger2009rebound-whirlpool --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
