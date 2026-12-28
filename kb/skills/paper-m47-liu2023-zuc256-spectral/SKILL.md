---
name: paper-m47-liu2023-zuc256-spectral
description: "Paper reproduction playbook for Fukang Liu, Santanu Sarkar, Willi Meier, Takanori Isobe (2023, m47-liu2023-zuc256-spectral) - Modular-Difference Initialization and Spectral Distinguishing Cryptanalysis of ZUC-256"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ZUC, 2.2-stream-cryptanalysis, m47-liu2023-zuc256-spectral]
---

# 论文复现指南：Modular-Difference Initialization and Spectral Distinguishing Cryptanalysis of ZUC-256（2023）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Santanu Sarkar, Willi Meier, Takanori Isobe, *"Modular-Difference Initialization and Spectral Distinguishing Cryptanalysis of ZUC-256"*（IACR ToSC 2022 / FSE 2023，2023；分类 `2.2-stream-cryptanalysis`；库内 slug `m47-liu2023-zuc256-spectral`）。
- **原始链接**：https://eprint.iacr.org/2022/1296
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`zuc`。
- **知识库关联攻击基准**：ZUC-256 spectral-distinguisher (dist 33/33r)。
- **严格边界**：通过 FWHT 精确核算 ZUC-256 S0/S1 非线性度并核验密钥流生成；不含 2^236 全轮谱区分攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `zuc` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Analyzes ZUC-256 initialization with modular differences and reports full ZUC-256 linear/spectral distinguishing bounds (~2^236).
- **关键攻击指标（ZUC-256）**：类型 `spectral-distinguisher`，攻击/区分轮数 `33/33`，时间 $2^{236.0}$，数据 $2^{236.0}$，内存 $2^{64.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_467_m47_zuc256_spectral`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.086s`（命令：`symagent repro-paper m47-liu2023-zuc256-spectral`）。
- **实测核心指标**：
  - `zuc_s0_nl`: `96`
  - `zuc_s1_nl`: `112`
  - `zuc_ks_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **ZUC 跨代数域运算交互**：ZUC 的 LFSR 定义在梅森素域 $\mathrm{GF}(2^{31}-1)$ 上，而 FSM 混合了模 $2^{32}$ 加法与 32-bit XOR，跨模数差分传播（模差/符号差/异或差）极易因忽略进位折返出错。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-liu2023-zuc256-spectral
symagent repro-paper m47-liu2023-zuc256-spectral --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
