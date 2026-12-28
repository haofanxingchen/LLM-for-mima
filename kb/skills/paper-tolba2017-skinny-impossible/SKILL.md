---
name: paper-tolba2017-skinny-impossible
description: "Paper reproduction playbook for Mohamed Fahmy Tolba, Ahmed Abdelkhalek, Amr Youssef (2017, openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny) - Impossible Differential Cryptanalysis of Reduced-Rou..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, 1.1-A, openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny]
---

# 论文复现指南：Impossible Differential Cryptanalysis of Reduced-Round SKINNY（2017）

## 1. 论文信息与边界声明
- **论文**：Mohamed Fahmy Tolba, Ahmed Abdelkhalek, Amr Youssef, *"Impossible Differential Cryptanalysis of Reduced-Round SKINNY"*（Lecture notes in computer science，2017；分类 `1.1-A`；库内 slug `openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-57339-7_7
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`skinny`。
- **严格边界**：核验 SKINNY-64/128 官方向量与 MixColumns 精确差分/线性分支数 BN=2（稀疏扩散导致长不可能差分）；非 18–22 轮完整密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `skinny` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：OpenAlex 自动检索条目；引用数 45；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_251_tolba2017_skinny_id`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.058s`（命令：`symagent repro-paper openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny`）。
- **实测核心指标**：
  - `skinny64_128_kat_ok`: `True`
  - `skinny_diff_bn`: `2`
  - `skinny_lin_bn`: `2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **SKINNY Tweakey 线性编排与稀疏扩散**：SKINNY MixColumns 分支数仅为 2（显著低于 MDS），Tweakey 按单元置换与 LFSR 线性更新；单密钥（SK）与相关 Tweakey（RTK）轮数口径必须严格隔离。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny
symagent repro-paper openalex-impossible-differential-cryptanalysis-of-reduced-round-skinny --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
