---
name: paper-ji2021-gift-rk-diff
description: "Paper reproduction playbook for Fulei Ji, Wentao Zhang, Chunning Zhou, Tianyou Ding (2021, openalex-improved-related-key-differential-cryptanalysis-on-gift) - Improved (Related-key) Differential Cryptanalysis on GIFT"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT, 1.1-A, openalex-improved-related-key-differential-cryptanalysis-on-gift]
---

# 论文复现指南：Improved (Related-key) Differential Cryptanalysis on GIFT（2021）

## 1. 论文信息与边界声明
- **论文**：Fulei Ji, Wentao Zhang, Chunning Zhou, Tianyou Ding, *"Improved (Related-key) Differential Cryptanalysis on GIFT"*（Lecture notes in computer science，2021；分类 `1.1-A`；库内 slug `openalex-improved-related-key-differential-cryptanalysis-on-gift`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-81652-0_8
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`gift`。
- **严格边界**：核验 GIFT-64/128 官方测试向量与 2 轮单比特相关密钥差分扩散权重；属相关密钥模型基元，不含完整轮相关密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `gift` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：OpenAlex 自动检索条目；引用数 26；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_254_ji2021_gift_rk_diff`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper openalex-improved-related-key-differential-cryptanalysis-on-gift`）。
- **实测核心指标**：
  - `gift64_kat_ok`: `True`
  - `rk_2r_diff_hw`: `1`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **GIFT S 盒与密钥注入位置**：GIFT 4-bit S 盒为硬件极简牺牲了差分均匀度（精确 DU=6 而非 4）；且 GIFT-64 轮密钥仅异或至每个半字节的低 2 位，相关密钥/单密钥分析不可混用。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-improved-related-key-differential-cryptanalysis-on-gift
symagent repro-paper openalex-improved-related-key-differential-cryptanalysis-on-gift --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
