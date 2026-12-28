---
name: paper-eichlseder2018-mantis6
description: "Paper reproduction playbook for Maria Eichlseder, Daniel Kales (2018, eichlseder2018mantis6) - Clustering Related-Tweak Characteristics: Application to MANTIS-6"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MANTIS, 1.1-A, eichlseder2018mantis6]
---

# 论文复现指南：Clustering Related-Tweak Characteristics: Application to MANTIS-6（2018）

## 1. 论文信息与边界声明
- **论文**：Maria Eichlseder, Daniel Kales, *"Clustering Related-Tweak Characteristics: Application to MANTIS-6"*（IACR ToSC 2018(2), pp. 111-132，2018；库内 slug `eichlseder2018mantis6`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2018.i2.111-132
- **关联算法**：`mantis`｜分类：`1.1/A`。
- **严格边界**：严格边界：验证 MANTIS6 12 轮双向加解密及 Tweak 单元置换 h 的群阶结构（相关 Tweak 差分聚类基础），不含 2^53.94 密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces systematic clustering of related-tweak differential characteristics and mounts a key-recovery attack on full 12-round MANTIS6 (time 2^53.94, data 2^53.94) and reduced MANTIS7.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_508_eichlseder2018_mantis6`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eichlseder2018mantis6`）。
- **实测核心指标**：
  - `mantis6_roundtrip_ok`: `True`
  - `tweak_perm_h_order`: `14`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MANTIS 采用 alpha-反射结构（解密等价于 k0', k1^alpha 加密），MANTIS5/6 的实用/聚类攻破均在相关 Tweak 模型下成立，MANTIS7（14 轮）仍具安全余量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eichlseder2018mantis6
symagent repro-paper eichlseder2018mantis6 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
