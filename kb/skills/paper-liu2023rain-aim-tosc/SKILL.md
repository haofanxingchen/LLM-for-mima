---
name: paper-liu2023rain-aim-tosc
description: "Paper reproduction playbook for Fukang Liu, Mohammad Mahzoun, Morten Øygarden, Willi Meier (2023, liu2023rain-aim-tosc) - Algebraic Attacks on RAIN and AIM Using Equivalent Representations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, RESCUE-XLIX, ANEMOI, algebraic-zk, liu2023rain-aim-tosc]
---

# 论文复现指南：Algebraic Attacks on RAIN and AIM Using Equivalent Representations（2023）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Mohammad Mahzoun, Morten Øygarden, Willi Meier, *"Algebraic Attacks on RAIN and AIM Using Equivalent Representations"*（ToSC 2023(4)，2023；库内 slug `liu2023rain-aim-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.166-186
- **关联算法**：`poseidon2`, `rescue-xlix`, `anemoi`｜分类：`algebraic-zk`。
- **严格边界**：ToSC 2023 RAIN/AIM Mersenne power-map bilinear equivalence y*x=x^8

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exploits low-degree equivalent polynomial representations of power-map S-boxes to mount improved algebraic attacks on the post-quantum signature symmetric primitives RAIN and AIM.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_liu2023rain_aim_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper liu2023rain-aim-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2023rain-aim-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Liu-Mahzoun-Oygarden-Meier RAIN/AIM equivalent bilinear identity y*x = x^8 verified exact on all 256 GF(2^8) elements`
  - `metrics`: `{'field': 'GF(2^8)', 'mersenne_exp': 7, 'bilinear_degree': 2, 'elements_verified': 256}`

## 4. 复现注意事项与易错陷阱
- Rescue-XLIX (ePrint 2020/1143 / Polygon Miden) 在 Goldilocks 素域上每轮交替执行正向幂盒 x^7 与逆向幂盒 x^{1/7} 配 4×4 Cauchy MDS，轮常量须由 SHAKE256 绑定域参数确定性派生以防弱常数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2023rain-aim-tosc
symagent repro-paper liu2023rain-aim-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
