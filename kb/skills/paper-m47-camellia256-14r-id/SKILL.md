---
name: paper-m47-camellia256-14r-id
description: "Paper reproduction playbook for Leibo Li, Keting Jia, Xiaoyun Wang, et al. (2016, m47-camellia256-14r-id) - Improved Impossible Differential and Meet-in-the-Middle Attacks on 14-Round Camellia-256"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA, 2.1-impossible-differential, m47-camellia256-14r-id]
---

# 论文复现指南：Improved Impossible Differential and Meet-in-the-Middle Attacks on 14-Round Camellia-256（2016）

## 1. 论文信息与边界声明
- **论文**：Leibo Li, Keting Jia, Xiaoyun Wang, et al., *"Improved Impossible Differential and Meet-in-the-Middle Attacks on 14-Round Camellia-256"*（IACR ToSC / FSE / SAC，2016；分类 `2.1-impossible-differential`；库内 slug `m47-camellia256-14r-id`）。
- **原始链接**：https://eprint.iacr.org/2015/712
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`camellia`。
- **知识库关联攻击基准**：Camellia-256 impossible-differential (14/24r)。
- **严格边界**：核验 RFC 3713 Camellia-256 官方测试向量；不含无 FL/FL^-1 14 轮完整不可能差分密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `camellia` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Reaches 14/24 rounds on Camellia-256 (without FL/FL^-1 layers) via impossible differential and meet-in-the-middle key recovery.
- **关键攻击指标（Camellia-256）**：类型 `impossible-differential`，攻击/区分轮数 `14/24`，时间 $2^{245.0}$，数据 $2^{120.0}$，内存 $2^{120.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_454_m47_camellia256_14r_id`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper m47-camellia256-14r-id`）。
- **实测核心指标**：
  - `camellia256_rfc3713_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Camellia $FL/FL^{-1}$ 层开关边界**：大量 11–14 轮不可能差分/MITM 论文假设移除 $FL/FL^{-1}$ 辅助层，复现与引用时必须显式标注是否含 $FL/FL^{-1}$。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-camellia256-14r-id
symagent repro-paper m47-camellia256-14r-id --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
