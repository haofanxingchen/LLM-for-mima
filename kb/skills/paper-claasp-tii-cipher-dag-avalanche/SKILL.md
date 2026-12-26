---
name: paper-claasp-tii-cipher-dag-avalanche
description: Architecture & reproduction playbook borrowing CLAASP (TII): unified CipherDAG IR compiling once into Python eval, Autoguess CP-SAT, and Lipmaa-Moriai/DDT CP-SAT differential search, plus SAC/Avalanche diffusion testing.
roles: lead, theorist, experimenter
tags: [paper-reproduction, CLAASP, cipher-ir, DAG, avalanche, SAC, PRESENT, SPECK]
---

# 框架借鉴与复现指南：CLAASP 统一 DAG 中间表示与雪崩扩散评估

## 1. 参考项目与设计理念
- **参考框架**：CLAASP（*Cryptographic Library for the Automated Analysis of Symmetric Primitives*, TII），核心思想是将对称密码抽象为有向无环图（DAG）组件中间表示，由同一份图定义自动派生代码执行、统计雪崩测试与多后端约束求解模型。
- **SymAgent 原生实现**：
  - [cipher_ir.py](file:///d:/毕设相关/symagent/src/symagent/analysis/cipher_ir.py)（`CipherDAG`）：支持 `INPUT / SBOX / XOR / ROTATE / LINEAR / MOD_ADD / OUTPUT` 节点，自动编译至 **Python 求值**、**Autoguess 最小猜测基 CP-SAT**、**DDT + 精确 Lipmaa–Moriai 模加 CP-SAT 差分搜索** 与 **Mermaid 图导出**；
  - [avalanche.py](file:///d:/毕设相关/symagent/src/symagent/analysis/avalanche.py)：面向全平台块密码的雪崩率、严格雪崩准则（SAC）最大偏差与扩散完备性评估。

## 2. 平台实测复现数据

### 2.1 `CipherDAG` 单图多后端编译验证
- **`PRESENT-2r`（6 节点：1 INPUT, 2 SBOX, 2 LINEAR, 1 OUTPUT）**：
  - CP-SAT 差分最优解：`probability_log2 = -4.0`（2 个活跃 S 盒），独立复核 `verified = True`；
  - 自动 Autoguess 反向推导：`guess_count = 0`，`verified = True`。
- **`SPECK32-2r`（12 节点：2 INPUT, 4 ROTATE, 2 MOD_ADD, 2 XOR, 2 OUTPUT）**：
  - Lipmaa–Moriai 精确 CP-SAT 差分最优解：`status = optimal`, `probability_log2 = -1.0`（`x0=0x40, y0=0x0 -> 0x8100, 0x8102`），`0.026s`，独立复核 `verified = True`；
- **`SPECK32-3r`（16 节点）**：
  - 精确 CP-SAT 差分最优解：`status = optimal`, `probability_log2 = -3.0`（`x0=0x2800, y0=0x10 -> 0x8100, 0x8102`），`0.049s`，与文献经典 3 轮最优界完全一致，独立复核 `verified = True`。

### 2.2 PRESENT 逐轮雪崩与 SAC 扩散收敛曲线（32 次随机密钥明文，16 输入比特）

| 轮数 | 平均雪崩率（理想 0.5） | SAC 最大偏差（理想 0） | 扩散完备性（理想 1.0） |
| ---: | ---: | ---: | ---: |
| 1 轮 | 0.03906 | 0.50000 | 0.06250 |
| 2 轮 | 0.09763 | 0.50000 | 0.25000 |
| 3 轮 | 0.24405 | 0.50000 | 0.99121 |
| 4 轮 | 0.38220 | 0.40625 | 1.00000 |
| 31 轮（全轮） | 0.50284 | 0.28125 | 1.00000 |

清晰刻画了 PRESENT 在 3–4 轮间完成全比特扩散（completeness 从 0.0625 → 0.25 → 0.991 → 1.000），在启动昂贵求解器前即可定位弱扩散轮窗口。

## 3. 复现入口与关联文件
- 实现：[cipher_ir.py](file:///d:/毕设相关/symagent/src/symagent/analysis/cipher_ir.py)、[avalanche.py](file:///d:/毕设相关/symagent/src/symagent/analysis/avalanche.py)
- Agent 工具：`analyze_cipher_dag`、`evaluate_avalanche`
