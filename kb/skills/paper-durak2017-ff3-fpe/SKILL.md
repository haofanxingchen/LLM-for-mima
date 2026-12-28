---
name: paper-durak2017-ff3-fpe
description: "Paper reproduction playbook for Betül Durak, Serge Vaudenay (2017, crypto2017-durak-vaudenay-ff3) - Breaking the FF3 Format-Preserving Encryption Standard over Small Domains"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-G, crypto2017-durak-vaudenay-ff3]
---

# 论文复现指南：Breaking the FF3 Format-Preserving Encryption Standard over Small Domains（2017）

## 1. 论文信息与边界声明
- **论文**：Betül Durak, Serge Vaudenay, *"Breaking the FF3 Format-Preserving Encryption Standard over Small Domains"*（CRYPTO 2017 (LNCS 10402)，2017；分类 `1.1-G`；库内 slug `crypto2017-durak-vaudenay-ff3`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-63715-0_23
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`aes`。
- **严格边界**：在基数 16 小域 8 轮 FF3-like Feistel 原型上验证左右 Tweak 异或轮索引引起的滑移碰撞缺陷；非完整 10^6 域统计学恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：针对 NIST SP 800-38G 格式保留加密标准 FF3 提出实用滑移与小域统计攻击，直接促使 NIST 撤销 FF3 并发布修订版 FF3-1，成为小域 Feistel 与 FPE 分析的里程碑工作。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_357_durak2017_ff3_fpe`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper crypto2017-durak-vaudenay-ff3`）。
- **实测核心指标**：
  - `small_domain_radix`: `16`
  - `ff3_tweak_xor_slide_identity`: `True`
  - `sample_ct`: `[15, 0]`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crypto2017-durak-vaudenay-ff3
symagent repro-paper crypto2017-durak-vaudenay-ff3 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
