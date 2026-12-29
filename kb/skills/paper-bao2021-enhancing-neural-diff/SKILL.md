---
name: paper-bao2021-enhancing-neural-diff
description: "Paper reproduction playbook for Zhenzhen Bao, Jian Guo, Meicheng Liu, Li Ma, Yi Tu (2021, eprint-2021-719) - Enhancing Differential-Neural Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, SIMON, 1.1-A, eprint-2021-719]
---

# 论文复现指南：Enhancing Differential-Neural Cryptanalysis（2021）

## 1. 论文信息与边界声明
- **论文**：Zhenzhen Bao, Jian Guo, Meicheng Liu, Li Ma, Yi Tu, *"Enhancing Differential-Neural Cryptanalysis"*（ePrint 2021/719，2021；分类 `1.1-A`；库内 slug `eprint-2021-719`）。
- **原始链接**：https://eprint.iacr.org/2021/719
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`speck, simon`。
- **知识库关联攻击基准**：SIMON32/64 neural-differential (16/32r); SPECK32/64 neural-differential (13/22r)。
- **严格边界**：在 4 轮 SPECK32/64 上实测 fresh-key 统计特征区分器准确率显著超随机，并以 10 轮随机负对照验证无过拟合；不含 13–16 轮深度残差网络训练与密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `speck, simon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In CRYPTO 2019, Gohr shows that well-trained neural networks can perform cryptanalytic distinguishing tasks superior to traditional differential distinguishers. Moreover, applying an unorthodox key guessing strategy, an 11-round key-recovery attack on a modern block cipher Speck32/64 improves upon the published state-of-the-art result. This calls into the next questions. To what extent is the advantage of machine learning (ML) over traditional methods, and whether the advantage generally exists in the cryptanalysis of modern ciphers? To answer the first question, we devised ML-based key-recovery attacks on more extended round-reduced Speck32/64. We achieved an improved 12-round and the first practical 13-round attacks. The essential for the new results is enhancing a classical component in the ML-based attacks, that is, the neutral bits. To answer the second question, we produced various neural distinguishers on round-reduced Simon32/64 and provided comparisons with their pure differential-based counterparts.
- **知识库审校注记**：已核验元数据与技术摘要（ePrint 2021/719, 2021），并在平台完成可运行复现。
- **关键攻击指标（SIMON32/64）**：类型 `neural-differential`，攻击/区分轮数 `16/32`，时间 $2^{25.48}$，数据 $2^{21.0}$。
- **关键攻击指标（SPECK32/64）**：类型 `neural-differential`，攻击/区分轮数 `13/22`，详见原文复杂度表。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_253_bao2021_neural_diff`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.13s`（命令：`symagent repro-paper eprint-2021-719`）。
- **实测核心指标**：
  - `speck32_4r_test_acc`: `0.842`
  - `speck32_4r_z`: `15.29`
  - `speck32_10r_control_z`: `-0.72`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **SPECK ARX 模加进位与旋转方向**：SPECK32/64 采用 `ROR(7)` / `ROL(2)` 与大端字解析，模加差分概率需用 Lipmaa–Moriai 精确公式，不可简化为纯 XOR 线性模型。
- **SIMON / Simeck AND 门二次非线性**：轮函数 $f(x)=(x^{\lll 1}\& x^{\lll 8})\oplus x^{\lll 2}$ 具有显著的差分壳聚类与低代数次数特性，单条 trail 概率常低估真实差分壳概率数个数量级。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-719
symagent repro-paper eprint-2021-719 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
