---
name: paper-m47-wang2015-streebog-rebound
description: "Paper reproduction playbook for Zongyue Wang, Hongbo Yu, Xiaoyun Wang, Jian Guo, Jérémy Jean (2015, m47-wang2015-streebog-rebound) - Collision and Preimage Cryptanalysis of Reduced-Round Streebog"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, STREEBOG, KUZNYECHIK, 2.1-rebound-and-mitm, m47-wang2015-streebog-rebound]
---

# 论文复现指南：Collision and Preimage Cryptanalysis of Reduced-Round Streebog（2015）

## 1. 论文信息与边界声明
- **论文**：Zongyue Wang, Hongbo Yu, Xiaoyun Wang, Jian Guo, Jérémy Jean, *"Collision and Preimage Cryptanalysis of Reduced-Round Streebog"*（FSE / CRYPTO / ToSC，2015；分类 `2.1-rebound-and-mitm`；库内 slug `m47-wang2015-streebog-rebound`）。
- **原始链接**：https://eprint.iacr.org/2014/769
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`streebog, kuznyechik`。
- **知识库关联攻击基准**：Streebog-512 rebound-collision (9/12r)。
- **严格边界**：核验 Streebog-512 RFC 6986 官方向量与共享 8-bit Pi S 盒组件审计；不含 9.5 轮压缩碰撞或 6 轮原像。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `streebog, kuznyechik` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Establishes 9.5/12-round compression collision and 6/12-round preimage (~2^496) on Streebog-512; full 12-round hash remains secure.
- **关键攻击指标（Streebog-512）**：类型 `rebound-collision`，攻击/区分轮数 `9/12`，时间 $2^{176.0}$，数据 $2^{0.0}$，内存 $2^{128.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_459_m47_streebog_rebound`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.033s`（命令：`symagent repro-paper m47-wang2015-streebog-rebound`）。
- **实测核心指标**：
  - `streebog512_kat_ok`: `True`
  - `shared_pi_sbox_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Streebog 与 Kuznyechik 共享 $\pi$ S 盒**：两者共用同一 8-bit 非线性置换 $\pi$ 与 64-bit 线性变换架构，但 Streebog 为 512-bit 12 轮哈希压缩函数，需区分哈希与分组密码攻击模型。
- **Kuznyechik $\pi$ S 盒隐含代数分解**：$\pi$ S 盒存在隐藏 TKlog 结构，但多集/结构分析目前限于 7/10 轮，全 10 轮仍保持安全边际。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-wang2015-streebog-rebound
symagent repro-paper m47-wang2015-streebog-rebound --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
