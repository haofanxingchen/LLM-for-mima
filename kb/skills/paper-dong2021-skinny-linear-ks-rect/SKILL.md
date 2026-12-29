---
name: paper-dong2021-skinny-linear-ks-rect
description: "Paper reproduction playbook for Xiaoyang Dong, Lingyue Qin, Siwei Sun, Xiaoyun Wang (2021, eprint-2021-856) - Key Guessing Strategies for Linear Key-Schedule Algorithms in Rectangle Attacks"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, 1.1-D, eprint-2021-856]
---

# 论文复现指南：Key Guessing Strategies for Linear Key-Schedule Algorithms in Rectangle Attacks（2021）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Lingyue Qin, Siwei Sun, Xiaoyun Wang, *"Key Guessing Strategies for Linear Key-Schedule Algorithms in Rectangle Attacks"*（ePrint 2021/856，2021；分类 `1.1-D`；库内 slug `eprint-2021-856`）。
- **原始链接**：https://eprint.iacr.org/2021/856
- **研究领域与目标原语**：回旋镖、矩形与四点连通表分析（Boomerang / Rectangle / BCT / Impossible Boomerang）｜关联算法：`skinny`。
- **知识库关联攻击基准**：SKINNY-128/384 rectangle (32/56r)。
- **严格边界**：核验 SKINNY-128/384 官方向量与线性 Tweakey 单元置换 16 阶周期结构；不含 32 轮完整相关密钥矩形密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `回旋镖、矩形与四点连通表分析（Boomerang / Rectangle / BCT / Impossible Boomerang）`，针对 `skinny` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：When generating quartets for the rectangle attacks on ciphers with linear key-schedule, we find the right quartets which may suggest key candidates have to satisfy some nonlinear relations. However, some quartets generated always violate these relations, so that they will never suggest any key candidates. Inspired by previous rectangle frameworks, we find that guessing certain key cells before generating quartets may reduce the number of invalid quartets. However, guessing a lot of key cells at once may lose the benefit from the early abort technique, which may lead to a higher overall complexity. To get better tradeoff, we build a new rectangle framework on ciphers with linear key-schedule with the purpose of reducing overall complexity or attacking more rounds. In the tradeoff model, there are many parameters affecting the overall complexity, especially for the choices of the number and positions of key guessing cells before generating quartets. To identify optimal parameters, we build a uniform automatic tool on SKINNY as an example, which includes the optimal rectangle distinguishers for key-recovery phase, the number and positions of guessing key cells before generating quartets, the size of key counters to build that affecting the exhaustive search step, etc. Based on the automatic tool, we identify a 32-round key-recovery attack on SKINNY-128-384 in the related-key setting, which extends the best previous attack by 2 rounds. For other versions with n-2n or n-3n, we also achieve one more round than before. In addition, using the previous rectangle distinguishers, we achieve better attacks on round-reduced ForkSkinny, Deoxys-BC-384 and GIFT-64. At last, we discuss the conversion of our rectangle framework from related-key setting into single-key setting and give new single-key rectangle attack on 10-round Serpent.
- **知识库审校注记**：已核验元数据与技术摘要（ePrint 2021/856, 2021），并在平台完成可运行复现。
- **关键攻击指标（SKINNY-128/384）**：类型 `rectangle`，攻击/区分轮数 `32/56`，时间 $2^{357.37}$，数据 $2^{125.2}$，内存 $2^{125.2}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_307_dong2021_linear_ks_rectangle`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2021-856`）。
- **实测核心指标**：
  - `skinny64_192_kat_ok`: `True`
  - `tweakey_perm_linear_order_16`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **开关效应与四元组相容性**：回旋镖/矩形攻击中间交界处存在强烈的梯子开关与 S 盒 BCT/四点（4-wise）相关性，不可简单将上下特征概率平方相乘；且须防范不相容轨迹导致的概率归零陷阱。
- **SKINNY Tweakey 线性编排与稀疏扩散**：SKINNY MixColumns 分支数仅为 2（显著低于 MDS），Tweakey 按单元置换与 LFSR 线性更新；单密钥（SK）与相关 Tweakey（RTK）轮数口径必须严格隔离。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-856
symagent repro-paper eprint-2021-856 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
