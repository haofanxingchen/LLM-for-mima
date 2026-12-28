---
name: paper-chen2026-rao-blackwell-neural
description: "Paper reproduction playbook for Xin Chen, Xiutao Feng (2026, arxiv-2612-20452) - Breaking the Training Wall in Neural Cryptanalysis: $L^2(Q)$ Rao-Blackwell Privileged Bridging"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, arxiv-2612-20452]
---

# 论文复现指南：Breaking the Training Wall in Neural Cryptanalysis: $L^2(Q)$ Rao-Blackwell Privileged Bridging（2026）

## 1. 论文信息与边界声明
- **论文**：Xin Chen, Xiutao Feng, *"Breaking the Training Wall in Neural Cryptanalysis: $L^2(Q)$ Rao-Blackwell Privileged Bridging"*（arXiv 2612.20452，2026；分类 `1.1-A`；库内 slug `arxiv-2612-20452`）。
- **原始链接**：https://arxiv.org/abs/2612.20452
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **严格边界**：在 3 轮 PRESENT 上实测验证 L^2(Q) Rao-Blackwell 特权中间状态条件期望目标方差严格低于原始二值 0/1 标签方差；不含大规模深度神经网络训练。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Neural differential distinguishers implicitly aggregate complex differential hulls, yet consistently stall well below the information-theoretic round limit. We show this ceiling is primarily an optimization wall: in deep rounds, binary real-versus-random labels retain unit variance, burying stochastic gradients in mini-batch noise, while black-box neural scores lack a composition rule across cipher splits. We introduce $L^2(Q)$ Rao-Blackwell Privileged Bridging, a framework exploiting white-box intermediate states offline during training while remaining strictly black-box online. Over a balanced joint trajectory distribution $Q$, it establishes an exact, assumption-free $L^2(Q)$ advantage decomposition for any bijective iterated cipher. Under the standard independent round-key assumption, regressing onto the intermediate posterior is Bayes-equivalent to binary-label regression while eliminating early-round label variance. In practice, regressing onto $d$-channel ZCA-whitened bridge features recovers the projected online posterior and amplifies parameter gradient signal-to-noise ratio by $Ω(1/σ_1)$ ($>10^2\times$ in deep rounds). Under strict black-box testing (up to $2^{26}$ ciphertext pairs), our method extends single-key neural distinguishing by two full rounds ($>5σ$ confidence) where end-to-end training collapses to random guessing: advancing PRESENT-64 from 8 to 10 key-protected rounds and GIFT-64-128 from 7 to 9 rounds (cutting 8-round data complexity by $44.8\times$). On SPECK32/64, it removes manual curricula at 7-8 rounds. Across all three ciphers, it substantially outperforms classical differential and prior end-to-end baselines. As an architecture-agnostic training wrapper, it also unlocks unmodified DBitNet on 9 standard rounds of PRESENT-64 and 9-round GIFT-64-128 where end-to-end training fails.
- **知识库审校注记**：arXiv 自动采集（published 2026-12-13，keyword=neural distinguisher/attack/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_272_chen2026_rao_blackwell`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.082s`（命令：`symagent repro-paper arxiv-2612-20452`）。
- **实测核心指标**：
  - `raw_binary_variance`: `0.249863`
  - `rao_blackwell_target_variance`: `0.124772`
  - `variance_reduction_ratio`: `0.4994`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2612-20452
symagent repro-paper arxiv-2612-20452 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
