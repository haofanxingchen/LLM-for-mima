---
name: paper-dong2024-sponge-mitm-framework
description: "Paper reproduction playbook for Xiaoyang Dong, Boxin Zhao, Lingyue Qin, Qingliang Hou, Shun Zhang, Xiaoyun Wang (2024, eprint-2024-604) - Generic MitM Attack Frameworks on Sponge Constructions"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, PHOTON, 1.1-J, eprint-2024-604]
---

# 论文复现指南：Generic MitM Attack Frameworks on Sponge Constructions（2024）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Boxin Zhao, Lingyue Qin, Qingliang Hou, Shun Zhang, Xiaoyun Wang, *"Generic MitM Attack Frameworks on Sponge Constructions"*（ePrint 2024/604，2024；分类 `1.1-J`；库内 slug `eprint-2024-604`）。
- **原始链接**：https://eprint.iacr.org/2024/604
- **研究领域与目标原语**：哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）｜关联算法：`ascon, photon`。
- **严格边界**：复现缩减 10-bit 分块中间相遇原像求解并核验 Ascon-Hash 官方向量长度；不含高轮 Ascon/PHOTON 完整原像攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）`，针对 `ascon, photon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We propose generic meet-in-the-middle frameworks for preimage and collision attacks on sponge-based hash functions, including Ascon-Hash and PHOTON.
- **知识库审校注记**：2024+ 文献覆盖条目；仅用于近年文献覆盖，不代表新增攻击记录。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_371_dong2024_sponge_mitm`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper eprint-2024-604`）。
- **实测核心指标**：
  - `mitm_preimage_verified`: `True`
  - `ascon_hash_len_hex`: `64`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **缩放截断比特与内存复杂度**：缩减比特（10–12 bit）MITM 或 XOR 组合器原像复现验证的是算法结构与复杂度曲线，放大到 256-bit 时内存表开销往往成为实际瓶颈。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **PHOTON 置换与海绵模式边界**：PHOTON 内部置换采用与 PRESENT 相同的 4-bit S 盒及序列化 MDS 矩阵，置换上的 7–12 轮零和区分器不等价于完整 PHOTON-Hash/PHOTON-Beetle 的碰撞或原像破解。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2024-604
symagent repro-paper eprint-2024-604 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
