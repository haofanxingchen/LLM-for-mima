---
name: paper-m47-shi2022-snowv-correlation
description: "Paper reproduction playbook for Zhenqing Shi, Bin Zhang, Dengguo Feng (2022, m47-shi2022-snowv-correlation) - Fast Correlation Attacks on SNOW-V and Related AES-Based Stream Ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-V, 2.2-correlation-attack, m47-shi2022-snowv-correlation]
---

# 论文复现指南：Fast Correlation Attacks on SNOW-V and Related AES-Based Stream Ciphers（2022）

## 1. 论文信息与边界声明
- **论文**：Zhenqing Shi, Bin Zhang, Dengguo Feng, *"Fast Correlation Attacks on SNOW-V and Related AES-Based Stream Ciphers"*（EUROCRYPT 2022 / IEEE TIT 2024，2022；分类 `2.2-correlation-attack`；库内 slug `m47-shi2022-snowv-correlation`）。
- **原始链接**：https://eprint.iacr.org/2022/222
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`snow-v`。
- **知识库关联攻击基准**：SNOW-V fast-correlation (16/16r)。
- **严格边界**：核验 SNOW-V 官方向量并在 10-bit LFSR 上实时运行快速相关攻击状态恢复；非 2^243.79 全轮 SNOW-V 攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `snow-v` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Full-round fast correlation attack against SNOW-V achieving time complexity ~2^243.79 and data ~2^235 via linear approximations across the AES-based FSM.
- **关键攻击指标（SNOW-V）**：类型 `fast-correlation`，攻击/区分轮数 `16/16`，时间 $2^{243.79}$，数据 $2^{235.0}$，内存 $2^{235.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_463_m47_snowv_correlation`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.069s`（命令：`symagent repro-paper m47-shi2022-snowv-correlation`）。
- **实测核心指标**：
  - `snowv_kat_ok`: `True`
  - `scaled_fca_recovered`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **SNOW-V 5G 字节序与 AES-NI FSM 线性逼近**：SNOW-V 的 LFSR 工作在 $\mathrm{GF}(2^{16})$ 扩展域而 FSM 调用完整 AES 轮函数，快速相关攻击的关键在于跨越 AES 轮构造低偏置线性掩码。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-shi2022-snowv-correlation
symagent repro-paper m47-shi2022-snowv-correlation --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
