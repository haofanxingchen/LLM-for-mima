---
name: paper-eprint2024-1300-neural-diff-survey
description: "Paper reproduction playbook for see ePrint (2024, curated-2024-neural-differential-survey) - Survey: Six Years of Neural Differential Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, curated-2024-neural-differential-survey]
---

# 论文复现指南：Survey: Six Years of Neural Differential Cryptanalysis（2024）

## 1. 论文信息与边界声明
- **论文**：see ePrint, *"Survey: Six Years of Neural Differential Cryptanalysis"*（ePrint 2024/1300，2024；分类 `1.1-A`；库内 slug `curated-2024-neural-differential-survey`）。
- **原始链接**：https://eprint.iacr.org/2024/1300
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **严格边界**：复现神经/统计差分区分器规范评测闭环：3 轮 PRESENT fresh-key 显著区分 + 7 轮随机负对照零显著性；不含大规模 GPU ResNet 训练。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：综述 2018–2024 神经差分密码分析的代表工作、数据集、评价方法与失败模式； 可帮助平台区分“神经区分器”与“传统差分特征/密钥恢复”。
- **知识库审校注记**：2024 综述；适合作为神经差分方向的入口。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_259_neural_diff_survey2024`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.268s`（命令：`symagent repro-paper curated-2024-neural-differential-survey`）。
- **实测核心指标**：
  - `present_3r_ml_acc`: `0.974`
  - `present_3r_ml_z`: `21.2`
  - `present_7r_neg_control_z`: `0.27`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-neural-differential-survey
symagent repro-paper curated-2024-neural-differential-survey --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
