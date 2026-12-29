---
name: paper-liu2024grain-dyncube-tosc
description: "Paper reproduction playbook for Chen Liu, Tian Tian (2024, liu2024grain-dyncube-tosc) - Dynamic Cube Attacks against Grain-128AEAD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128AEAD, GRAIN-V1, stream-cube, liu2024grain-dyncube-tosc]
---

# 论文复现指南：Dynamic Cube Attacks against Grain-128AEAD（2024）

## 1. 论文信息与边界声明
- **论文**：Chen Liu, Tian Tian, *"Dynamic Cube Attacks against Grain-128AEAD"*（IACR ToSC 2024(2)，2024；库内 slug `liu2024grain-dyncube-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.190-221
- **关联算法**：`grain-128aead`, `grain-v1`｜分类：`stream-cube`。
- **严格边界**：实测全初始化 Grain-128AEAD 单比特 IV 翻转认证标签的完全雪崩，对照降轮动态立方区分器。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops improved dynamic cube distinguishers and key-recovery attacks on round-reduced NIST LWC finalist Grain-128AEAD by crafting conditional dynamic cube variables that nullify NFSR feedback terms.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_liu2024grain_dyncube`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper liu2024grain-dyncube-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `grain128aead_1bit_iv_tag_hd`: `32`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2024grain-dyncube-tosc
symagent repro-paper liu2024grain-dyncube-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
