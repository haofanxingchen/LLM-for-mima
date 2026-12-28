---
name: paper-ashur2016rx-fse
description: "Paper reproduction playbook for Tomer Ashur, Yunwen Liu (2016, ashur2016rx-fse) - Rotational Cryptanalysis in the Presence of Constants (RX-Differential Cryptanalysis)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, SIMON, CHACHA20, rx-differential, ashur2016rx-fse]
---

# 论文复现指南：Rotational Cryptanalysis in the Presence of Constants (RX-Differential Cryptanalysis)（2016）

## 1. 论文信息与边界声明
- **论文**：Tomer Ashur, Yunwen Liu, *"Rotational Cryptanalysis in the Presence of Constants (RX-Differential Cryptanalysis)"*（IACR ToSC 2016(1)，2016；库内 slug `ashur2016rx-fse`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/535
- **关联算法**：`speck`, `simon`, `chacha20`｜分类：`rx-differential`。
- **严格边界**：Exhaustive 4-bit modular-addition rotational probability (90/256).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_ashur2016rx_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ashur2016rx-fse`）。
- **实测核心指标**：
  - `paper_slug`: `ashur2016rx-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exact 4-bit modular-addition rotational probability verified exhaustively vs Daum formula (108/256 = 0.421875)`
  - `metrics`: `{'matches': 108, 'total': 256, 'prob': 0.421875, 'formula': 0.421875}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ashur2016rx-fse
symagent repro-paper ashur2016rx-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
