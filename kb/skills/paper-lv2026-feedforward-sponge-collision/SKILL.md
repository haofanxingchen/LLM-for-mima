---
name: paper-lv2026-feedforward-sponge-collision
description: "Paper reproduction playbook for Ruixi Lv, Guozhen Liu, Shun Li, Siwei Sun (2026, eprint-2026-2998) - Differential Collision Resistance of Feed-Forward Sponge Variants"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.2-H, eprint-2026-2998]
---

# 论文复现指南：Differential Collision Resistance of Feed-Forward Sponge Variants（2026）

## 1. 论文信息与边界声明
- **论文**：Ruixi Lv, Guozhen Liu, Shun Li, Siwei Sun, *"Differential Collision Resistance of Feed-Forward Sponge Variants"*（ePrint 2026/2998，2026；分类 `1.2-H`；库内 slug `eprint-2026-2998`）。
- **原始链接**：https://eprint.iacr.org/2026/2998
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`present`。
- **严格边界**：在 16-bit 截断前馈海绵 Sponge-DM（P(x)^x）上实时搜出碰撞消息对并独立验真；参数缩放至 16-bit。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Feed-forward sponge variants have recently been proposed in independent lines of work to overcome the capacity bound limitation of the sponge construction and to strengthen provable (second-)preimage security. Representative examples include Sponge-DM, Sponge-DM$^{c}$, Sponge-EDM$^{c}$, and Sponge-F$^{P,pd}$. While these designs improve generic security guarantees, their behavior under dedicated cryptanalysis remains largely unexplored. Focusing on differential collision attacks, we...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-11-23，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_394_lv2026_feedforward_sponge`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.089s`（命令：`symagent repro-paper eprint-2026-2998`）。
- **实测核心指标**：
  - `sponge_dm_16bit_collision_pair`: `[233, 235]`
  - `colliding_tag`: `0x25e7`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2998
symagent repro-paper eprint-2026-2998 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
