---
name: paper-todo2015-xiang2016-aes-division-property
description: Formal CP-SAT word-based Division Property solver for full 128-bit AES-128 (Todo EUROCRYPT 2015; Xiang et al. ASIACRYPT 2016) proving 3r/4r balancedness and the exact 5r classical integral barrier.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, division-property, integral, CP-SAT, EUROCRYPT-2015, ASIACRYPT-2016]
---

# 论文复现指南：AES-128 字级 Division Property 积分边界 CP-SAT 形式化证明（EUROCRYPT 2015 / ASIACRYPT 2016）

## 1. 论文信息与边界声明
- **论文**：
  1. Yosuke Todo, *"Structural Evaluation by Generalized Integral Property"*（EUROCRYPT 2015，提出 Division Property）；
  2. Zejun Xiang, Wentao Zhang, Zhenzhen Bao, Dongdai Lin, *"Applying MILP Method to Searching Integral Distinguishers based on Division Property"*（ASIACRYPT 2016，将 Division Property 转化为 MILP/CP-SAT 自动搜索）。
- **复现范围**：在完整 128-bit AES-128（8-bit 7 次双射 S-box + ShiftRows + 4 字节列可逆线性 MixColumns）上构建字级 Division Property CP-SAT 求解器，形式化证明 3 完整轮、4 完整轮的 16/16 字节平衡性，并证毕第 5 轮经典字级积分边界。
- **严格边界**：字级 Division Property 刻画的是经典高阶差分/积分平衡界（4 完整轮），并不否定 5 轮 Multiple-of-8 等基于碰撞轨道的区分器；标准单密钥黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
- 为每个 8-bit 字节赋予整数度数变量 $k_i \in \{0, \dots, 8\}$（$k_i=8$ 表示该字节遍历，$k_i=0$ 表示常量）。
- 8-bit 7 次双射 S-box 满足 $k_{in}=0 \Leftrightarrow k_{out}=0$、$k_{in}=8 \Leftrightarrow k_{out}=8$、$1 \le k_{in} \le 7 \Leftrightarrow 1 \le k_{out} \le 7$；每列可逆 MixColumns 保持度数之和守恒 $\sum_{r=0}^3 b_r = \sum_{r=0}^3 a_r$。
- 若从初始输入度数到输出单位向量 $e_j$（仅第 $j$ 字节为 1，其余为 0）不存在合法 Division Trail（求解器返回 `INFEASIBLE`），则第 $j$ 字节在积分集上的异或和**严格为零（平衡）**。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_division_property.py`（CLI 入口 `symagent aes-blackbox-frontier --mode divprop`）
- **实测结果（总耗时 0.224 秒）**：
  - 3 完整轮（1 活跃字节）：**`16/16` 字节形式化证毕平衡**（全部 16 个单位向量 `INFEASIBLE`）；
  - 4 完整轮（1 活跃对角）：**`16/16` 字节形式化证毕平衡**；
  - 5 轮（1 活跃对角）：`r5_1diag_byte0_balanced = false`，返回显式合法 Division Trail 度数和轨迹 **`[32, 32, 32, 12, 3, 1]`**，证明经典字级积分区分器止步于 4 完整轮。

## 4. 复现关键要点与易错陷阱
- **必须分别约束 `0` 与 `8` 两个端点**：若遗漏 $k_{in}=8 \Leftrightarrow k_{out}=8$（双射满度不可降阶），求解器会错误地将满度字节直接降为 1，导致 3 轮与 4 轮的合法积分性质丢失。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode divprop
pytest tests/test_aes_blackbox_mitm_and_divprop.py -k division_property
```
- 实现：`src/symagent/analysis/aes_division_property.py`
- 测试：`tests/test_aes_blackbox_mitm_and_divprop.py`
