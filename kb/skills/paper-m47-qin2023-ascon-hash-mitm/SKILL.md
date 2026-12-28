---
name: paper-m47-qin2023-ascon-hash-mitm
description: "Paper reproduction playbook for Lingyue Qin, Xiaoyang Dong, Xiaoyun Wang, Keting Jia, Yunwen Liu (2023, m47-qin2023-ascon-hash-mitm) - Meet-in-the-Middle Preimage Attacks on Sponge-Based Hashing (4-Round Ascon-Hash/XO..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, 2.1-mitm-preimage, m47-qin2023-ascon-hash-mitm]
---

# 论文复现指南：Meet-in-the-Middle Preimage Attacks on Sponge-Based Hashing (4-Round Ascon-Hash/XOF) & NIST SP 800-232（2023）

## 1. 论文信息与边界声明
- **论文**：Lingyue Qin, Xiaoyang Dong, Xiaoyun Wang, Keting Jia, Yunwen Liu, *"Meet-in-the-Middle Preimage Attacks on Sponge-Based Hashing (4-Round Ascon-Hash/XOF) & NIST SP 800-232"*（EUROCRYPT 2023 / NIST SP 800-232 (2025)，2023；分类 `2.1-mitm-preimage`；库内 slug `m47-qin2023-ascon-hash-mitm`）。
- **原始链接**：https://eprint.iacr.org/2023/129
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`ascon`。
- **知识库关联攻击基准**：Ascon-Hash meet-in-the-middle-preimage (4/12r)。
- **严格边界**：核验 Ascon-Hash 摘要并在 10-bit 缩放压缩上运行中间相遇原像恢复；不含 4 轮完整 Ascon-Hash MITM 原像。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `ascon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Achieves 4-round MitM preimage attacks on Ascon-Hash and Ascon-XOF; NIST finalized Ascon as SP 800-232 in August 2025.
- **关键攻击指标（Ascon-Hash）**：类型 `meet-in-the-middle-preimage`，攻击/区分轮数 `4/12`，时间 $2^{247.0}$，数据 $2^{0.0}$，内存 $2^{128.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_457_m47_ascon_hash_mitm`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper m47-qin2023-ascon-hash-mitm`）。
- **实测核心指标**：
  - `ascon_hash_len_hex`: `64`
  - `mitm_preimage_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-qin2023-ascon-hash-mitm
symagent repro-paper m47-qin2023-ascon-hash-mitm --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
