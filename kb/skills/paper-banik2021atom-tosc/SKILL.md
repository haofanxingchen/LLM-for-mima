---
name: paper-banik2021atom-tosc
description: "Paper reproduction playbook for Subhadeep Banik (2021, banik2021atom-tosc) - Atom: A Stream Cipher with Double Key Filter"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-V1, TRIVIUM, stream-cipher-design, banik2021atom-tosc]
---

# 论文复现指南：Atom: A Stream Cipher with Double Key Filter（2021）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, *"Atom: A Stream Cipher with Double Key Filter"*（IACR ToSC 2021(1)，2021；库内 slug `banik2021atom-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i1.5-36
- **关联算法**：`grain-v1`, `trivium`｜分类：`stream-cipher-design`。
- **严格边界**：实测 Grain-v1 双寄存器流密码单比特 IV 翻转密流雪崩并对照 Atom 双密钥滤波 TMDTO 边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the hardware-oriented stream cipher Atom combining Grain-like LFSR/NFSR registers with a double key-filter protecting against time-memory-data tradeoff attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_banik2021atom`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper banik2021atom-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `grain_v1_1bit_iv_hd`: `69`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2021atom-tosc
symagent repro-paper banik2021atom-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
