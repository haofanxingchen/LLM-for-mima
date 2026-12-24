---
name: paper-liu2016-arx-linear
description: Paper reproduction playbook for Liu, Wang & Rijmen (ACNS 2016, liu2016arxlinear) Automatic Search of Linear Trails in ARX via modular-addition carry automaton on SPECK-32/64.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARX, linear, SPECK, carry-automaton, liu2016arxlinear]
---

# 论文复现指南：ARX 模加线性特征自动搜索（ACNS 2016）

## 1. 论文信息与边界声明
- **论文**：Yunwen Liu, Qingju Wang, Vincent Rijmen, *"Automatic Search of Linear Trails in ARX with Applications to SPECK and Chaskey"*（ACNS 2016，LNCS 9696，pp. 485–499，库内 slug `liu2016arxlinear`）。
- **复现范围**：基于模加线性相关进位自动机（Wallén / Schulte-Geers / Liu–Wang–Rijmen 递推约束）在 4 轮 SPECK-32/64 上搜索线性特征，并对输出路径做独立相关性复核。
- **严格边界**：覆盖 4/22 轮 SPECK-32/64 的特征级搜索与独立复核，不是完整 22 轮密钥恢复。

## 2. 论文核心思想
1. **ARX 中模加线性相关性不能按位独立拆分**：模加 $(x \boxplus y) = z$ 的进位链导致各比特掩码高度耦合，但 Schulte-Geers 证明其精确线性相关性可用一个从高位到低位（MSB → LSB）的简单有限状态进位自动机刻画。
2. **精确相关性权重与自动化编码**：记中间辅助变量 $u_i$ 表示进位掩码传播状态，每比特仅需极少线性/布尔约束即可完整刻画合法掩码三元组 $(\alpha, \beta \to \gamma)$ 及其精确相关性 $-\log_2 |\mathrm{corr}| = \mathrm{hw}(u)$，从而支持 SAT/CP-SAT/MILP 自动搜索多轮 SPECK/Chaskey 线性特征。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_reproductions.py::repro_liu2016_arxlinear`
- **实测结果**：
  - 调用 `arx_linear.speck_search(rounds=4, word_bits=16)` 求得 4 轮 SPECK-32/64 合法线性特征：`input_mask = 4523820a`、`output_mask = 08800880`，`correlation_log2 = -20.0`，经独立逐轮模加相关性复核通过（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **掩码传播方向与差分相反**：差分经过 XOR 分支复制、经模加正向进位（LSB → MSB）；线性掩码经过分支相加（XOR）、经模加由高位到低位（MSB → LSB）递推，最易写反进位方向。
- **旋转常数与字节序**：SPECK-32/64 使用 $(\alpha=7, \beta=2)$，而 SPECK-64/128 等更大变体使用 $(8, 3)$，模型参数必须与 `ciphers/speck.py` 一一对齐。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper liu2016arxlinear
```
- 实现：`src/symagent/analysis/paper_reproductions.py`、`src/symagent/analysis/arx_linear.py`
