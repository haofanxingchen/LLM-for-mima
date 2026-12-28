---
name: paper-wronski2023-grain-qubo-annealing
description: "Paper reproduction playbook for Michał Wroński, Elżbieta Burek, Mateusz Leśniak (2023, eprint-2023-1502) - (In)security of stream ciphers against quantum annealing attacks on the example of the Grain 128 and Grain 128..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128, 1.1-F, eprint-2023-1502]
---

# 论文复现指南：(In)security of stream ciphers against quantum annealing attacks on the example of the Grain 128 and Grain 128a ciphers（2023）

## 1. 论文信息与边界声明
- **论文**：Michał Wroński, Elżbieta Burek, Mateusz Leśniak, *"(In)security of stream ciphers against quantum annealing attacks on the example of the Grain 128 and Grain 128a ciphers"*（ePrint 2023/1502，2023；分类 `1.1-F`；库内 slug `eprint-2023-1502`）。
- **原始链接**：https://eprint.iacr.org/2023/1502
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`grain-128`。
- **严格边界**：穷举验证 AND 门 QUBO 惩罚哈密顿量 H=xy-2xz-2yz+3z 的基态精确等价性（能隙 ≥1）及 Grain-128 密钥流；非真实量子退火机运行。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `grain-128` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The security level of a cipher is a key parameter. While general-purpose quantum computers significantly threaten modern symmetric ciphers, other quantum approaches like quantum annealing have been less concerning. However, this paper argues that a quantum annealer specifically designed to attack Grain 128 and Grain 128a ciphers could soon be technologically feasible. Such an annealer would require 5,751 (6,751) qubits and 77,496 (94,708) couplers, with a qubit connectivity of 225 (249). Notably, the forthcoming D-Wave Advantage 2 with Zephyr topology will feature over 7,000 qubits and 60,000 couplers and a qubit connectivity 20. This work also shows that modern stream ciphers like Grain 128 and Grain 128a could be vulnerable to quantum annealing attacks. Although the exact complexity of quantum annealing is unknown, heuristic estimates suggest a \(\sqrt{N}\) exponential advantage over simulated annealing for problems with \(N\) variables. We detail how to transform algebraic attacks on Grain ciphers into the QUBO problem, making our attack potentially more efficient than classical brute-force methods. We also show that applying our attack to rescaled versions of the Grain cipher, namely Grain \( l \) and Grain \( la \) versions, where \( l \) represents the key size, leads to our attack overtaking both brute-force and Grover's attacks for sufficiently large \( l \). This is true, provided that quantum annealing has an exponential advantage over simulated annealing. Specifically, it is sufficient for the time complexity of quantum annealing for problems with \( N \) variables to be $e^{N^{\beta}}$ for any \( \beta < 1 \). Finally, given the general nature of our attack method, all new ciphers should be scrutinized for vulnerability to quantum annealing attacks and at least match the AES cipher in terms of security level.
- **知识库审校注记**：ePrint 搜索自动采集（2024-08-20，keyword=quantum+stream/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_334_wronski2023_grain_qubo`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper eprint-2023-1502`）。
- **实测核心指标**：
  - `and_gate_qubo_ground_states_exact`: `True`
  - `min_excited_energy_gap`: `1`
  - `grain128_ks_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Grain-128 / Grain-128AEAD 初始化时钟与认证截断**：Grain-128 需 256 轮初始化（Grain-128AEADv2 为 320 轮，且隔位抽取密钥流与认证位），动态立方与近碰撞复现须严格对齐抽头索引。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-1502
symagent repro-paper eprint-2023-1502 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
