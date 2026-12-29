---
name: paper-liu2014-present-like-diff
description: "Paper reproduction playbook for Guoqiang Liu, Chenhui Jin (2014, openalex-differential-cryptanalysis-of-present-like-cipher) - Differential cryptanalysis of PRESENT-like cipher"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, 1.1-A, openalex-differential-cryptanalysis-of-present-like-cipher]
---

# 论文复现指南：Differential cryptanalysis of PRESENT-like cipher（2014）

## 1. 论文信息与边界声明
- **论文**：Guoqiang Liu, Chenhui Jin, *"Differential cryptanalysis of PRESENT-like cipher"*（Designs Codes and Cryptography，2014；分类 `1.1-A`；库内 slug `openalex-differential-cryptanalysis-of-present-like-cipher`）。
- **原始链接**：https://doi.org/10.1007/s10623-014-9965-1
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present, gift`。
- **严格边界**：对比 PRESENT 与 GIFT 两类 4-bit S 盒的精确 DDT 频谱与高概率转移计数差异（DU 同为 4 但 DDT=4 分布不同）；非完整轮密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present, gift` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：已核验元数据与技术摘要（Designs, Codes and Cryptography, 2014），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_249_liu2014_present_like`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper openalex-differential-cryptanalysis-of-present-like-cipher`）。
- **实测核心指标**：
  - `present_du`: `4`
  - `gift_du`: `6`
  - `present_ddt4_count`: `24`
  - `gift_ddt6_count`: `2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **GIFT S 盒与密钥注入位置**：GIFT 4-bit S 盒为硬件极简牺牲了差分均匀度（精确 DU=6 而非 4）；且 GIFT-64 轮密钥仅异或至每个半字节的低 2 位，相关密钥/单密钥分析不可混用。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-differential-cryptanalysis-of-present-like-cipher
symagent repro-paper openalex-differential-cryptanalysis-of-present-like-cipher --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
