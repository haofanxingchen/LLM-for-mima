---
name: paper-khovratovich2010-skein-rotational
description: "Paper reproduction playbook for Dmitry Khovratovich, Ivica Nikolić, Christian Rechberger (2010, khovratovich2010skein-rotational) - Rotational Rebound Attacks on Reduced Skein"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKEIN, 1.1-J, khovratovich2010skein-rotational]
---

# 论文复现指南：Rotational Rebound Attacks on Reduced Skein（2010）

## 1. 论文信息与边界声明
- **论文**：Dmitry Khovratovich, Ivica Nikolić, Christian Rechberger, *"Rotational Rebound Attacks on Reduced Skein"*（ASIACRYPT 2010 (LNCS 6477, pp. 1-19)，2010；库内 slug `khovratovich2010skein-rotational`）。
- **原始链接**：https://eprint.iacr.org/2010/396
- **关联算法**：`skein`｜分类：`1.1/J`。
- **严格边界**：严格边界：验证 Skein-512-256 哈希实现与非退化摘要输出，不含 53/57 轮 Threefish 旋转 Rebound 区分搜索。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces rotational rebound cryptanalysis for ARX hashes, producing known-key distinguishers on 53/72 rounds of Threefish-256 and 57/72 rounds of Threefish-512 (Skein-512 compression core).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_528_khovratovich2010_skein_rotational`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper khovratovich2010skein-rotational`）。
- **实测核心指标**：
  - `skein512_256_digest_prefix`: `39ccc4554a8b3185`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper khovratovich2010skein-rotational
symagent repro-paper khovratovich2010skein-rotational --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
