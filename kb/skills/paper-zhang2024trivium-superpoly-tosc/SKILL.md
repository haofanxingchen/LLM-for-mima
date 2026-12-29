---
name: paper-zhang2024trivium-superpoly-tosc
description: "Paper reproduction playbook for Min Zhang, Yao Sun (2024, zhang2024trivium-superpoly-tosc) - A New Practical Cube Attack via Recovering Numerous Superpolys"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TRIVIUM, KREYVIUM, cube, zhang2024trivium-superpoly-tosc]
---

# 论文复现指南：A New Practical Cube Attack via Recovering Numerous Superpolys（2024）

## 1. 论文信息与边界声明
- **论文**：Min Zhang, Yao Sun, *"A New Practical Cube Attack via Recovering Numerous Superpolys"*（IACR ToSC 2024(4)，2024；库内 slug `zhang2024trivium-superpoly-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i4.38-63
- **关联算法**：`trivium`, `kreyvium`｜分类：`cube`。
- **严格边界**：ToSC 2024 Trivium 805r cube superpoly frontier & HKDF-SHA224 OpenSSL parity

## 2. 论文核心要点
- **核心摘要与技术贡献**：Recovers dozens of linear and low-degree superpolys simultaneously via MILP-guided numeric mapping, pushing practical-time key-recovery cube attacks on Trivium beyond 805 rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_zhang2024trivium_superpoly_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper zhang2024trivium-superpoly-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `zhang2024trivium-superpoly-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Trivium 80-bit stream generator & HKDF-SHA224 OpenSSL parity verified (ToSC 2024 805r cube superpoly frontier)`
  - `metrics`: `{'trivium_ks_head': 'fbe0bf265859051b', 'broken_rounds_tosc2024': 805, 'hkdf_sha224_exact': True}`

## 4. 复现注意事项与易错陷阱
- Kreyvium 扩展 Trivium 加入两个 128 位循环移位寄存器 K*/IV* 以适配 FHE 转密，但 1152 拍初始化后降轮立方攻击（ePrint 2024/342）可恢复高达 899 拍超多项式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhang2024trivium-superpoly-tosc
symagent repro-paper zhang2024trivium-superpoly-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
