---
name: paper-eprint-2026-2458-camellia-leak
description: "Paper reproduction playbook for Master-Key Recovery from Internal Activation Leakage in ReLU Realizations of Camellia (2026, eprint-2026-2458): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Camellia, Feistel, S-box, Autoguess, key-recovery, eprint-2026-2458]
---

# 论文复现指南：Camellia S 盒代数属性、BitTrail 差分与激活泄漏密钥桥恢复（2026）

## 1. 论文信息与边界声明
- **论文**：Kwangjo Kim, *"Master-Key Recovery from Internal Activation Leakage in ReLU Realizations of Camellia"*（ePrint 2026/2458, 2026；分类 `1.1-A`；库内 slug `eprint-2026-2458`）。
- **原始链接**：https://eprint.iacr.org/2026/2458
- **严格边界**：验证 Camellia 8-bit S1 盒指标（DU=4, NL=112）、1 轮 BitTrail 活跃比特与 2 轮 Feistel 激活泄漏密钥桥 Autoguess 求解；不含完整 ReLU 神经网络提取攻击。

## 2. 核心方法与建模要点
- **结构特性**：Camellia 是 128-bit Feistel 标准密码，采用仿射等价于 AES S 盒的 4 个 8-bit S 盒（$S_1..S_4$，DU=4, NL=112, 代数次数 7）。在 ReLU/侧信道内部激活泄漏场景下，一旦获知部分轮函数中间激活输入，Feistel 方程组可立即反解轮密钥。
- **复现步骤**：计算 Camellia $S_1$ 精确 FWHT 非线性度（112）与 DU（4），运行 `camellia_trail.search(rounds=1)` 验证 1 轮活跃比特，再通过 `autoguess.solve_guess_and_determine` 对 2 轮 Feistel 激活泄漏关系求解最小猜测基（`guess_count = 0`，全自动确定 `k1, k2`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.284s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-2458`
- **camellia_s1_du**：`4`
- **camellia_s1_nl**：`112`
- **camellia_s1_lat_max**：`16`
- **camellia_s1_degree**：`7`
- **camellia_1r_active_bits**：`1`
- **feistel_leak_min_guesses**：`0`

## 4. 易错陷阱与方法边界
- Camellia $S_2, S_3, S_4$ 由 $S_1$ 经输入/输出 1-bit 循环移位派生，保持相同的 DU/NL 但差分表索引不同。
- 侧信道/ReLU 激活泄漏属于带泄漏辅助攻击模型，不能直接与黑盒单密钥攻击轮数等同比较。

## 5. 复现入口与关联文件
- Agent 工具：`solve_guess_and_determine`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-2458 --json`
- [camellia_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/camellia_trail.py)
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)
