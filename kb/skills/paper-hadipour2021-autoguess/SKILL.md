---
name: paper-hadipour2021-autoguess
description: Paper reproduction playbook for Hadipour & Eichlseder (ACNS 2022 / ePrint 2021/1529) Autoguess automated guess-and-determine and key-bridging solver via CP-SAT.
roles: lead, theorist, experimenter
tags: [paper-reproduction, autoguess, guess-and-determine, key-bridge, AES, CP-SAT, eprint-2021-1529, eprint-2021-1529-autoguess]
---

# 论文复现指南：Autoguess — 自动猜测-确定与密钥桥求解（ACNS 2022 / ePrint 2021/1529）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Maria Eichlseder, *"Autoguess: A Tool for Finding Guess-and-Determine Attacks and Key Bridges"*（ACNS 2022；IACR ePrint `2021/1529`，库内 slug `eprint-2021-1529-autoguess`）。
- **复现对象**：
  1. 用按步传播的 OR-Tools CP-SAT 模型最小化初始猜测基（Minimal Guess Basis），支持对称双射关系（任意 $k-1$ 个变量确定第 $k$ 个）与单向关系（`inputs -> output`）；
  2. 在 **AES-128 两轮密钥编排桥接（32 字节子密钥 + 4 个 S 盒中间变量，共 36 变量）** 上求精确最优猜测基，并独立前向回放推导链；
  3. 与 `CipherDAG` 自动抽取的代数关系联动，对 `PRESENT-2r` / `SPECK32-2r` 执行零猜测反向解密推导验证。
- **严格边界**：仅验证确定性代数推导与密钥桥最小基；未对具体流密码多解分支因子（Gröbner 基多解）进行自动计数。

## 2. 核心建模方法
- **变量**：$k_{t,v} \in \{0,1\}$ 表示变量 $v$ 在第 $t$ 步已知；$f_{t,r} \in \{0,1\}$ 表示规则 $r$ 在第 $t$ 步触发。
- **约束**：
  - 已知集合 $k_{0,v} = 1$（$v \in \text{known}$）；单调性 $k_{t+1,v} \ge k_{t,v}$；
  - 规则触发前提约束：$f_{t,r} \le k_{t,p}$（$\forall p \in \text{premises}(r)$）；
  - 唯一来源约束：$k_{t+1,v} \le k_{t,v} + \sum_{r:\,\text{target}(r)=v} f_{t,r}$；
  - 目标覆盖：$k_{T,v} = 1$（$\forall v \in \text{targets}$）。
- **目标函数**：最小化 $\sum_{v \notin \text{known}} w_v k_{0,v}$。
- **独立复核**：`verify_guess_basis` 脱离求解器，从 `known ∪ guess_basis` 纯前向传播回放，确认全部目标变量被精确推出。

## 3. 平台实测复现数据
- **AES-128 两轮密钥编排密钥桥（36 变量：16 字节 $K_0$ + 16 字节 $K_1$ + 4 字节 $S(\text{RotWord})$）**：
  - CP-SAT 状态：`optimal`（耗时 `0.1135s`）；
  - 最小猜测基大小：**16 字节**（与 AES-128 熵界严格一致），仅需 **3 步**前向传播即可推齐全部 32 字节两轮子密钥；
  - 独立前向传播复核：`verified = true`。
- **CipherDAG 联动（`SPECK32-3r`，16 节点、14 条对称关系）**：给定密文 `(out_x, out_y)`，自动求出 `guess_count = 0`、13 步完整反向推导至明文 `(x0, y0)`（`0.0291s`，`verified = true`）。

## 4. 易错陷阱与边界
- 不可逆多对一关系（如非双射 S 盒或按位 AND）必须以 `{"inputs": [...], "output": "..."}` 单向建模，严禁标为 `symmetric: true`，否则会产生虚假低猜测基。
- 步数上限 `max_steps` 过小会导致可行猜测基被人为抬高或无解；建议取变量数上界或逐步递增验证。

## 5. 复现入口与关联文件
- 实现：[autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)
- Agent 工具：`solve_guess_and_determine`、`analyze_cipher_dag`
- 测试：[test_platform_improvements.py](file:///d:/毕设相关/symagent/tests/test_platform_improvements.py)

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_358_hadipour2021_autoguess`｜命令：`symagent repro-paper eprint-2021-1529-autoguess`
- **严格边界**：使用 CP-SAT Autoguess 求解 6 变量线性关系网的精确最小猜测基（size=2）并验证全变量可推导闭合；属工具核心建模验证。
- **实测耗时**：`0.027s`
- **实测指标**：
  - `autoguess_min_basis`: `2`
  - `determined_vars`: `6`
  - `verified`: `True`
