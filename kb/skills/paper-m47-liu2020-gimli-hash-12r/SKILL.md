---
name: paper-m47-liu2020-gimli-hash-12r
description: "Paper reproduction playbook for Fukang Liu, Takanori Isobe, Willi Meier, Zhongfeng Zhang (2020, m47-liu2020-gimli-hash-12r) - Cryptanalysis of Full-Round Gimli Permutation and 12/18-Round Gimli-Hash Collisions"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIMLI, 2.1-hash-collision, m47-liu2020-gimli-hash-12r]
---

# 论文复现指南：Cryptanalysis of Full-Round Gimli Permutation and 12/18-Round Gimli-Hash Collisions（2020）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Takanori Isobe, Willi Meier, Zhongfeng Zhang, *"Cryptanalysis of Full-Round Gimli Permutation and 12/18-Round Gimli-Hash Collisions"*（CRYPTO 2020 / IACR ToSC 2021，2020；分类 `2.1-hash-collision`；库内 slug `m47-liu2020-gimli-hash-12r`）。
- **原始链接**：https://eprint.iacr.org/2020/744
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`gimli`。
- **知识库关联攻击基准**：Gimli-Hash collision (12/24r)。
- **严格边界**：核验 Gimli-Hash 输出与 2 轮活跃门差分路径搜索；不含 12/18 轮完整碰撞消息构造。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `gimli` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Presents 12/24-round standard-IV collisions, 18/24-round semi-free-start collisions, 8-round practical collisions, and 5-round preimages on Gimli-Hash.
- **关键攻击指标（Gimli-Hash）**：类型 `collision`，攻击/区分轮数 `12/24`，时间 $2^{108.0}$，数据 $2^{0.0}$，内存 $2^{64.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_452_m47_gimli_hash_12r`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.053s`（命令：`symagent repro-paper m47-liu2020-gimli-hash-12r`）。
- **实测核心指标**：
  - `gimli_perm_len`: `48`
  - `gimli_2r_trail_found`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Gimli 48 字节置换状态与双轮交换**：Gimli 状态固定为 48 字节（3×4 个 32-bit 字），每 2 轮/4 轮交替执行 Small-Swap 与 Big-Swap，差分路径搜索必须严格区分轮索引 mod 4。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-liu2020-gimli-hash-12r
symagent repro-paper m47-liu2020-gimli-hash-12r --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
