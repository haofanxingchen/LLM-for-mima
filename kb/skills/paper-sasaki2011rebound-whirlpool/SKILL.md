---
name: paper-sasaki2011rebound-whirlpool
description: "Paper reproduction playbook for Yu Sasaki (2011, sasaki2011rebound-whirlpool) - Meet-in-the-Middle Preimage Attacks on AES Hashing Modes and an Application to Whirlpool"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, WHIRLPOOL, AES, rebound-mitm-preimage, sasaki2011rebound-whirlpool]
---

# 论文复现指南：Meet-in-the-Middle Preimage Attacks on AES Hashing Modes and an Application to Whirlpool（2011）

## 1. 论文信息与边界声明
- **论文**：Yu Sasaki, *"Meet-in-the-Middle Preimage Attacks on AES Hashing Modes and an Application to Whirlpool"*（FSE 2011 (LNCS 6733, pp. 378-396)，2011；库内 slug `sasaki2011rebound-whirlpool`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-21702-9_22
- **关联算法**：`whirlpool`, `aes`｜分类：`rebound/mitm-preimage`。
- **严格边界**：Whirlpool 5-round rebound outbound analysis paired with automated CipherDAG MitM dependency modeling.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines start-from-the-middle rebound/MitM techniques with biclique/initial-structure tricks to mount 5-round preimage attacks on Whirlpool and 7-round AES-based hashing modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_sasaki2011rebound_whirlpool`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.048s`（命令：`symagent repro-paper sasaki2011rebound-whirlpool`）。
- **实测核心指标**：
  - `whirlpool_rebound_ok`: `True`
  - `whirlpool_outbound_log2`: `-56.0`
  - `dag_mitm_feasible`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sasaki2011rebound-whirlpool
symagent repro-paper sasaki2011rebound-whirlpool --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
