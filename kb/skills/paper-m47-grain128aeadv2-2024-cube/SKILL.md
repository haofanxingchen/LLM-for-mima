---
name: paper-m47-grain128aeadv2-2024-cube
description: "Paper reproduction playbook for NIST LWC Grain-128AEADv2 Cryptanalysis Literature (2022–2025) (2024, m47-grain128aeadv2-2024-cube) - Three-Subset Division Property and Dynamic Cube Analysis of Grain-128AEADv2"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128AEAD, 2.3-division-and-cube, m47-grain128aeadv2-2024-cube]
---

# 论文复现指南：Three-Subset Division Property and Dynamic Cube Analysis of Grain-128AEADv2（2024）

## 1. 论文信息与边界声明
- **论文**：NIST LWC Grain-128AEADv2 Cryptanalysis Literature (2022–2025), *"Three-Subset Division Property and Dynamic Cube Analysis of Grain-128AEADv2"*（IACR ToSC / ePrint 2022–2024，2024；分类 `2.3-division-and-cube`；库内 slug `m47-grain128aeadv2-2024-cube`）。
- **原始链接**：https://eprint.iacr.org/2022/1401
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`grain-128aead`。
- **知识库关联攻击基准**：Grain-128AEADv2 division-cube (193/320r)。
- **严格边界**：核验 Grain-128AEAD 密钥流并在 48 轮缩减初始化上完成 2 维立方 BLR 验证；不含 193 步三子集可分性恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `grain-128aead` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Updates reduced-initialization cube and three-subset division property bounds on Grain-128AEADv2 (320 initialization clocks).
- **关键攻击指标（Grain-128AEADv2）**：类型 `division-cube`，攻击/区分轮数 `193/320`，时间 $2^{96.0}$，数据 $2^{64.0}$，内存 $2^{40.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_471_m47_grain128aeadv2_cube`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.025s`（命令：`symagent repro-paper m47-grain128aeadv2-2024-cube`）。
- **实测核心指标**：
  - `grain128aead_ct_len`: `24`
  - `cube_48r_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Grain-128AEAD 密钥流/MAC 交织抽取**：初始化后偶数位用于加密、奇数位输入认证累加器，封装密文长度含 8 字节认证标签，测试时切勿与纯密钥流长度混淆。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-grain128aeadv2-2024-cube
symagent repro-paper m47-grain128aeadv2-2024-cube --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
