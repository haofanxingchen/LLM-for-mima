---
name: paper-dobraunig2016-mantis5
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Daniel Kales, Florian Mendel (2016, dobraunig2016mantis5) - Practical Key-Recovery Attack on MANTIS5"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MANTIS, 1.1-A, dobraunig2016mantis5]
---

# 论文复现指南：Practical Key-Recovery Attack on MANTIS5（2016）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Daniel Kales, Florian Mendel, *"Practical Key-Recovery Attack on MANTIS5"*（IACR ToSC 2016(2), pp. 248-260，2016；库内 slug `dobraunig2016mantis5`）。
- **原始链接**：https://eprint.iacr.org/2016/754
- **关联算法**：`mantis`｜分类：`1.1/A`。
- **严格边界**：严格边界：验证 MANTIS5 ePrint 2016/660 附录 B.2 官方向量、Midori Sb0 对合 S 盒（DU=4）与 alpha-反射加解密性质，不含 2^38 完整密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents a practical related-tweak differential key-recovery attack on the full 10-round MANTIS5 tweakable block cipher with ~2^28 chosen plaintexts and ~2^38 time.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_507_dobraunig2016_mantis5`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dobraunig2016mantis5`）。
- **实测核心指标**：
  - `mantis5_official_kat_ok`: `True`
  - `sbox_involutive`: `True`
  - `sbox_du`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MANTIS 采用 alpha-反射结构（解密等价于 k0', k1^alpha 加密），MANTIS5/6 的实用/聚类攻破均在相关 Tweak 模型下成立，MANTIS7（14 轮）仍具安全余量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2016mantis5
symagent repro-paper dobraunig2016mantis5 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
