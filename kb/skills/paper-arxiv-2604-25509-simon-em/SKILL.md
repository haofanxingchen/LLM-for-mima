---
name: paper-arxiv-2604-25509-simon-em
description: "Paper reproduction playbook for Simon's Algorithm for the Even-Mansour Cipher on Quantum Hardware (2026, arxiv-2604-25509): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, quantum, Simon, Even-Mansour, Q2, GF2, arxiv-2604-25509]
---

# 论文复现指南：Even–Mansour 密码的 Simon 量子周期查找精确模拟与密钥恢复（2026）

## 1. 论文信息与边界声明
- **论文**：Anina Köhler, Jakob Murauer, Tim Heine, Stefan Rosemann, Tobias Hemmert, *"Simon's Algorithm for the Even-Mansour Cipher on Quantum Hardware"*（arXiv 2604.25509, 2026；分类 `1.1-K`；库内 slug `arxiv-2604-25509`）。
- **原始链接**：https://arxiv.org/abs/2604.25509
- **严格边界**：对 6-bit 与 8-bit Even–Mansour 执行精确 Walsh–Hadamard 量子测量分布采样与 GF(2) 高斯消元，100% 恢复 (k1, k2) 并核验全定义域，同时给出 128-bit 量子资源界；非真实超导硬件执行。

## 2. 核心方法与建模要点
- **Kuwakado–Morii 攻击原理**：对 Even–Mansour 构造 $E_{k_1,k_2}(x) = P(x \oplus k_1) \oplus k_2$，定义周期函数 $f(x) = E(x) \oplus P(x)$，显然对任意 $x$ 有 $f(x \oplus k_1) = f(x)$，即隐藏周期 $s = k_1$。Simon 量子电路测量得到与 $k_1$ 正交的向量 $y$（$\langle y, k_1 \rangle = 0 \pmod 2$），采样 $O(n)$ 次凑足秩 $n-1$ 后经 GF(2) 高斯消元即可求得 $k_1$，再由 $k_2 = E(0) \oplus P(k_1)$ 恢复全部密钥。
- **精确量子分布模拟**：调用 `advanced_primitives.simulate_simon_even_mansour` 按精确振幅公式 $\Pr[y] = 2^{-2n}\sum_z |\sum_{f(x)=z}(-1)^{\langle x,y\rangle}|^2$ 在 6-bit 与 8-bit Even–Mansour 上验证概率总和为 `1.0`、非正交泄漏为 `0.0`，分别仅用 **5 次**与 **10 次**量子查询即 100% 精确恢复 $(k_1, k_2)$ 并核验全定义域；并给出 128-bit Simon 量子资源估算（$2^8$ 次查询，较经典加速 120 bits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.013s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper arxiv-2604-25509`
- **em_6bit**：`queries=5`, `recovered_k1=0x37`, `recovered_k2=0x1d`, `all_inputs_verified=True`
- **em_8bit**：`queries=10`, `recovered_k1=0xa9`, `recovered_k2=0xdc`, `all_inputs_verified=True`
- **em_128bit_simon_queries_log2**：`8.0`
- **em_128bit_speedup_log2**：`120.0`

## 4. 易错陷阱与方法边界
- Simon 攻击需要 **Q2 量子叠加查询**（对手能向秘密密钥加密预言机提交量子叠加态），在仅允许离线量子计算的 Q1 模型下不适用。
- 真实 NISQ 硬件存在退相干噪声，测量输出会混入非正交错误向量，需结合容错线性方程求解。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper arxiv-2604-25509 --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
