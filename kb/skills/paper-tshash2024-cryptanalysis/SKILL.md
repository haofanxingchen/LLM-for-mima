---
name: paper-tshash2024-cryptanalysis
description: "Paper reproduction playbook for see DOI (2024, curated-2024-ts-hash-cryptanalysis) - Cryptanalysis of TS-Hash"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, 1.2-H, curated-2024-ts-hash-cryptanalysis]
---

# 论文复现指南：Cryptanalysis of TS-Hash（2024）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Cryptanalysis of TS-Hash"*（IACR Communications in Cryptology，2024；分类 `1.2-H`；库内 slug `curated-2024-ts-hash-cryptanalysis`）。
- **原始链接**：https://doi.org/10.62056/akjbhey6b
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`ascon`。
- **严格边界**：在 12-bit 截断海绵结构上实时复现截断碰撞与 2 轮零和区分验证；非完整 TS-Hash 专用攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `ascon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：对 TS-Hash 进行密码分析，属于近年 Hash 结构/压缩函数分析工作； 可用于补充 Hash 碰撞/原像方向的近期方法。
- **知识库审校注记**：2024；攻击类型/复杂度待从论文核对。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_387_tshash2024_cryptanalysis`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.029s`（命令：`symagent repro-paper curated-2024-ts-hash-cryptanalysis`）。
- **实测核心指标**：
  - `trunc_collision_found`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-ts-hash-cryptanalysis
symagent repro-paper curated-2024-ts-hash-cryptanalysis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
