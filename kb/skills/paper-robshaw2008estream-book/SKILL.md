---
name: paper-robshaw2008estream-book
description: "Paper reproduction playbook for Matthew J. B. Robshaw (Editor), Olivier Billet (Editor) (2008, robshaw2008estream-book) - New Stream Cipher Designs: The eSTREAM Finalists"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SALSA20, RABBIT, HC128, SOSEMANUK, TRIVIUM, GRAIN-128, MICKEY, textbook-estream, robshaw2008estream-book]
---

# 论文复现指南：New Stream Cipher Designs: The eSTREAM Finalists（2008）

## 1. 论文信息与边界声明
- **论文**：Matthew J. B. Robshaw (Editor), Olivier Billet (Editor), *"New Stream Cipher Designs: The eSTREAM Finalists"*（Springer LNCS 4986 (ISBN 978-3-540-68350-6)，2008；库内 slug `robshaw2008estream-book`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-68351-3
- **关联算法**：`salsa20`, `rabbit`, `hc128`, `sosemanuk`, `trivium`, `grain-128`, `mickey`｜分类：`textbook/estream`。
- **严格边界**：Complete live KAT verification across all 7 eSTREAM Final Portfolio software and hardware winners.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Official Springer LNCS volume collecting specifications and cryptanalytic evaluations of all eSTREAM Final Portfolio software and hardware stream ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_robshaw2008estream_book`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.029s`（命令：`symagent repro-paper robshaw2008estream-book`）。
- **实测核心指标**：
  - `estream_7_winners_verified`: `{'rabbit': True, 'hc128': True, 'sosemanuk': True, 'mickey': True, 'salsa20': True, 'trivium': True, 'grain-128': True}`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Rabbit (RFC 4503) 的 8 路耦合非线性计数器系统带进位位 phi，且初始化须迭代 4 轮后重混计数器再进入密钥流输出；IV 安装采用 64 位分段交叉叠加。
- HC-128 维护两张 512×32-bit 动态更新表 P/Q，每 512 步切换更新表并采用不同 h1/h2 查表函数；不可遗漏初始化阶段 1024 步静音运行。
- SOSEMANUK 结合 Serpent-24 密钥初始化、10 级 GF(2^32) LFSR 与 2 寄存器 FSM，并通过 Serpent S2 比特切片输出 4×32-bit 密钥流块。
- MICKEY 2.0 的 R/S 寄存器存在不规则时钟控制（control_bit_r / control_bit_s）与非线性反馈掩码 COMP0/COMP1/FB0/FB1，初始化 100 拍预时钟不可省略。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper robshaw2008estream-book
symagent repro-paper robshaw2008estream-book --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
