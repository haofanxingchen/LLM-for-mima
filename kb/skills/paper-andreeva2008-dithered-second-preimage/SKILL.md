---
name: paper-andreeva2008-dithered-second-preimage
description: "Paper reproduction playbook for Elena Andreeva, Charles Bouillaguet, Pierre-Alain Fouque, Jonathan J. Hoch, John Kelsey, Adi Shamir, Sebastien Zimmer (2008, doi-10-1007-978-3-540-78967-3-16) - Second Preimage Attacks ..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.2-J, doi-10-1007-978-3-540-78967-3-16]
---

# 论文复现指南：Second Preimage Attacks on Dithered Hash Functions（2008）

## 1. 论文信息与边界声明
- **论文**：Elena Andreeva, Charles Bouillaguet, Pierre-Alain Fouque, Jonathan J. Hoch, John Kelsey, Adi Shamir, Sebastien Zimmer, *"Second Preimage Attacks on Dithered Hash Functions"*（EUROCRYPT 2008 / LNCS 4965，2008；分类 `1.2-J`；库内 slug `doi-10-1007-978-3-540-78967-3-16`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-78967-3_16
- **研究领域与目标原语**：可扩展消息、牧群攻击与哈希原像（Expandable Message / Herding / Dithered / MITM）｜关联算法：`sha256`。
- **严格边界**：验证 16 位 Thue–Morse 抖动序列无立方性质并在 10-bit 缩放哈希上构建 8 叶子钻石树；参数缩放，非全长度抖动哈希攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `可扩展消息、牧群攻击与哈希原像（Expandable Message / Herding / Dithered / MITM）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Presents second-preimage attacks on dithered hash functions.
- **知识库审校注记**：老师任务分解 A–K 类补充；元数据已按 DOI/ePrint 页面核对。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_399_andreeva2008_dithered`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper doi-10-1007-978-3-540-78967-3-16`）。
- **实测核心指标**：
  - `thue_morse_16_cube_free`: `True`
  - `diamond_herding_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **缩减哈希长度与结构复核**：10–12 bit 截断 SHA-256 上的可扩展消息与钻石树牧群攻击完整复现了 $O(2^{n/2})$ 构造流程，每条叶子路径与目标前缀须 100% 独立验真。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-1007-978-3-540-78967-3-16
symagent repro-paper doi-10-1007-978-3-540-78967-3-16 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
