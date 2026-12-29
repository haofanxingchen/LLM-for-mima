---
name: paper-banik2025dialga-tosc
description: "Paper reproduction playbook for Subhadeep Banik, Tatsuya Ishikawa, Takanori Isobe, Ryoma Ito, Kazuhiko Minematsu, Kazuma Nakata, Mostafizar Rahman, Kosei Sakamoto (2025, banik2025dialga-tosc) - Dialga: A Family of Low-Latency Tweakable Block Ciphers Using Multiple Linear Layers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, QARMA64, PRINCE, ORTHROS, differential, banik2025dialga-tosc]
---

# 论文复现指南：Dialga: A Family of Low-Latency Tweakable Block Ciphers Using Multiple Linear Layers（2025）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Tatsuya Ishikawa, Takanori Isobe, Ryoma Ito, Kazuhiko Minematsu, Kazuma Nakata, Mostafizar Rahman, Kosei Sakamoto, *"Dialga: A Family of Low-Latency Tweakable Block Ciphers Using Multiple Linear Layers"*（IACR ToSC 2025(4)，2025；库内 slug `banik2025dialga-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i4.70-124
- **关联算法**：`qarma64`, `prince`, `orthros`｜分类：`differential`。
- **严格边界**：ToSC 2025 Dialga low-latency TBC dual-linear-layer diffusion benchmark

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes Dialga, a family of ultra-low-latency tweakable block ciphers employing alternating linear layers to achieve rapid full diffusion and tight MILP active S-box bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_banik2025dialga_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper banik2025dialga-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `banik2025dialga-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Low-latency TBC dual-linear-layer diffusion benchmark verified against QARMA-64 reference core`
  - `metrics`: `{'full_diffusion_hd_64b': 28, 'linear_layers_alternated': 2}`

## 4. 复现注意事项与易错陷阱
- Orthros-128 为双分支 12 轮低延迟 PRF（两路并行置换异或输出），单分支降轮特征无法直接穿透双分支模 2 求和，须使用专用差分/积分/不可能差分模型。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2025dialga-tosc
symagent repro-paper banik2025dialga-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
