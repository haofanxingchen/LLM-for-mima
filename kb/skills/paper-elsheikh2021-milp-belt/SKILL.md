---
name: paper-elsheikh2021-milp-belt
description: "Paper reproduction playbook for Muhammad ElSheikh (2021, handle-2021-elsheikh-thesis) - MILP-aided Cryptanalysis of Some Block Ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, BELT, 1.1-B, handle-2021-elsheikh-thesis]
---

# 论文复现指南：MILP-aided Cryptanalysis of Some Block Ciphers（2021）

## 1. 论文信息与边界声明
- **论文**：Muhammad ElSheikh, *"MILP-aided Cryptanalysis of Some Block Ciphers"*（PhD thesis, Concordia University，2021；分类 `1.1-B`；库内 slug `handle-2021-elsheikh-thesis`）。
- **原始链接**：https://spectrum.library.concordia.ca/id/eprint/988518/
- **研究领域与目标原语**：线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）｜关联算法：`belt`。
- **严格边界**：核验 Bel-T-256 官方向量、H-S 盒全 256 字节积分零和性质与 32-bit 模加 MSB 差分基元；非论文完整 MILP 多轮攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）`，针对 `belt` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：PhD thesis covering MILP models for differential trails through modular additions and bit-based division property; includes the Bel-T-256 differential and integral attack chapters.
- **知识库审校注记**：与 AfricaCrypt 2019 / SAC 2018 两篇论文内容重叠；作为 Bel-T 分析的完整长文来源保留。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_283_elsheikh2021_milp_belt`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper handle-2021-elsheikh-thesis`）。
- **实测核心指标**：
  - `belt256_kat_ok`: `True`
  - `belt_h_256_integral_xor`: `0`
  - `mod32_msb_diff_prob`: `1.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **Walsh 谱尺度与统计检验样本量**：注意区分全 Walsh 值 $W(a,b)\in[-2^n,2^n]$、偏差 $\varepsilon=W/2^{n+1}$ 与相关度 $c=W/2^n$ 的 2 倍换算；经验相关性检验须控制样本量 $N \gg c^{-2}$ 并检查负对照分布。
- **Bel-T（STB 34.101.31）小端字序与 $G_r$ 变换**：Bel-T 的 32-bit 字采用小端序，且 $G_r$ 函数先经 4 个并行 8-bit `H` S 盒再做 32-bit 循环左移 $r$ 位。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper handle-2021-elsheikh-thesis
symagent repro-paper handle-2021-elsheikh-thesis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
