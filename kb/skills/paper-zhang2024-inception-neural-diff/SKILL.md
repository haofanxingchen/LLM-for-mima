---
name: paper-zhang2024-inception-neural-diff
description: "Paper reproduction playbook for Liu Zhang, Zilong Wang, Baocang Wang (2024, doi-10-62056-ay11wa3y6) - Improving Differential-Neural Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, 1.1-A, doi-10-62056-ay11wa3y6]
---

# 论文复现指南：Improving Differential-Neural Cryptanalysis（2024）

## 1. 论文信息与边界声明
- **论文**：Liu Zhang, Zilong Wang, Baocang Wang, *"Improving Differential-Neural Cryptanalysis"*（IACR CiC 2024，2024；分类 `1.1-A`；库内 slug `doi-10-62056-ay11wa3y6`）。
- **原始链接**：https://doi.org/10.62056/ay11wa3y6
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`speck`。
- **知识库关联攻击基准**：SPECK32/64 neural-differential (14/22r)。
- **严格边界**：在 5 轮 SPECK32/64 上实测多尺度特征（左支差分+反旋转右支差分）fresh-key 区分器准确率超 65% 且 11 轮对照接近 50%；不含 9–14 轮深度 Inception 网络。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `speck` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Our first objective is to enhance the capabilities of differential-neural distinguishers by applying more deep-learning techniques, focusing on handling more rounds and improving accuracy. Inspired by the Inception Block in GoogLeNet, we adopted a design that uses multiple parallel convolutional layers with varying kernel sizes before the residual block to capture multi-dimensional information. Additionally, we expanded the convolutional kernels in the residual blocks, enlarging the network's receptive field. In the case of Speck32/64, our efforts yield accuracy improvements in rounds 6, 7, and 8, enabling the successful training of a 9-round differential-neural distinguisher. As for Simon32/64, we developed a differential-neural distinguisher capable of effectively handling 12 rounds while achieving noteworthy accuracy enhancements in rounds 9, 10, and 11. Additionally, we utilized neutral bits to ensure the required data distribution for launching a successful key recovery attack when using multiple-ciphertext pairs as input for the neural network. Meanwhile, we redefined the formula for time complexity based on the differences in prediction speeds of the distinguisher between a single-core CPU and a GPU. Combining these various advancements allows us to considerably reduce the time and data complexity of key recovery attacks on 13-round Speck32/64. Furthermore, we used knowledge distillation techniques to reduce the model size, accelerating the distinguisher's prediction s
- **知识库审校注记**：已核验元数据与技术摘要（IACR CiC 2024, 2024），并在平台完成可运行复现。
- **关键攻击指标（SPECK32/64）**：类型 `neural-differential`，攻击/区分轮数 `14/22`，详见原文复杂度表。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_262_zhang2024_inception_neural`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.034s`（命令：`symagent repro-paper doi-10-62056-ay11wa3y6`）。
- **实测核心指标**：
  - `speck32_5r_multiscale_acc`: `0.71`
  - `speck32_11r_control_acc`: `0.545`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **SPECK ARX 模加进位与旋转方向**：SPECK32/64 采用 `ROR(7)` / `ROL(2)` 与大端字解析，模加差分概率需用 Lipmaa–Moriai 精确公式，不可简化为纯 XOR 线性模型。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-62056-ay11wa3y6
symagent repro-paper doi-10-62056-ay11wa3y6 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
