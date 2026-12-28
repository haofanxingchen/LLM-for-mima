---
name: paper-iothash2025-sat-cryptanalysis
description: "Paper reproduction playbook for see DOI (2025, curated-2025-iot-hash-sat) - Lightweight Hash Function Design for the Internet of Things: Structure and SAT-Based Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.2-H, curated-2025-iot-hash-sat]
---

# 论文复现指南：Lightweight Hash Function Design for the Internet of Things: Structure and SAT-Based Cryptanalysis（2025）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Lightweight Hash Function Design for the Internet of Things: Structure and SAT-Based Cryptanalysis"*（Algorithms 18(9)，2025；分类 `1.2-H`；库内 slug `curated-2025-iot-hash-sat`）。
- **原始链接**：https://doi.org/10.3390/a18090550
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`present`。
- **严格边界**：使用 Z3 位向量 SMT/SAT 求解器精确逆向 8-bit 轻量级 Davies-Meyer 压缩原像并独立重算校验；属缩减规模 SAT 建模演示。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：讨论 IoT 轻量 Hash 设计与 SAT 分析； 可作为 Hash 结构 + SAT 建模的近期工程参考。
- **知识库审校注记**：2025；具体算法/攻击结果待核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_388_iothash2025_sat`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.012s`（命令：`symagent repro-paper curated-2025-iot-hash-sat`）。
- **实测核心指标**：
  - `z3_sat`: `True`
  - `recovered_preimage_byte`: `0x38`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2025-iot-hash-sat
symagent repro-paper curated-2025-iot-hash-sat --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
