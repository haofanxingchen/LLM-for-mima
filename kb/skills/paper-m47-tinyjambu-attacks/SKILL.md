---
name: paper-m47-tinyjambu-attacks
description: "Paper reproduction playbook for Teng et al. (2021), Li et al. (ToSC 2022), Related-Key Forgery Literature (2023–2024) (2024, m47-tinyjambu-2022-2024) - Cube, Linear, and Related-Key Differential Forgery Attacks on Tin..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, TINYJAMBU, 2.1-aead-cryptanalysis, m47-tinyjambu-2022-2024]
---

# 论文复现指南：Cube, Linear, and Related-Key Differential Forgery Attacks on TinyJAMBU（2024）

## 1. 论文信息与边界声明
- **论文**：Teng et al. (2021), Li et al. (ToSC 2022), Related-Key Forgery Literature (2023–2024), *"Cube, Linear, and Related-Key Differential Forgery Attacks on TinyJAMBU"*（IACR ToSC 2022 / ePrint 2021/1164 / 2023–2024，2024；分类 `2.1-aead-cryptanalysis`；库内 slug `m47-tinyjambu-2022-2024`）。
- **原始链接**：https://eprint.iacr.org/2021/1164
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`tinyjambu`。
- **知识库关联攻击基准**：TinyJAMBU-192 differential-forgery (1152/1152r)。
- **严格边界**：在 128 步与 384 步 TinyJAMBU 上实测差分扩散增长并核验双向一致性；非 428 步立方/全轮相关密钥伪造。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `tinyjambu` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Establishes 428-step cube KR, 387-step nonce-respecting linear KR, and full-round related-key differential forgery (~2^33) on TinyJAMBU-192/256.
- **关键攻击指标（TinyJAMBU-192）**：类型 `differential-forgery`，攻击/区分轮数 `1152/1152`，时间 $2^{33.0}$，数据 $2^{33.0}$，内存 $2^{16.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_447_m47_tinyjambu_attacks`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper m47-tinyjambu-2022-2024`）。
- **实测核心指标**：
  - `tinyjambu_128s_hw`: `9.625`
  - `tinyjambu_384s_hw`: `58.5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **TinyJAMBU 128-bit NLFSR 步数与相关密钥边界**：TinyJAMBU 仅依赖 128-bit 极简 NLFSR，相关密钥差分伪造（RK 模型）不可与标准单密钥 Nonce-Respecting 安全边界混淆。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-tinyjambu-2022-2024
symagent repro-paper m47-tinyjambu-2022-2024 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
