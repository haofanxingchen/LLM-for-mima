---
name: paper-wu2013-aegis-aead
description: "Paper reproduction playbook for Hongjun Wu, Bart Preneel (2013, sac2013-wu-preneel-aegis) - AEGIS: A Fast Authenticated Encryption Algorithm"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, ROCCA-S, 1.3-K, sac2013-wu-preneel-aegis]
---

# 论文复现指南：AEGIS: A Fast Authenticated Encryption Algorithm（2013）

## 1. 论文信息与边界声明
- **论文**：Hongjun Wu, Bart Preneel, *"AEGIS: A Fast Authenticated Encryption Algorithm"*（SAC 2013 (LNCS 8282)，2013；分类 `1.3-K`；库内 slug `sac2013-wu-preneel-aegis`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-43414-7_10
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`aes, rocca-s`。
- **严格边界**：验证 AES MixColumns 单字节 MDS 扩散（BN=5）及同类 AES-NI 高速 AEAD 认证往返；非 AEGIS 完整汇编实现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `aes, rocca-s` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出基于 AES 轮函数的高速认证加密族 AEGIS（AEGIS-128 / 128L / 256），作为 CAESAR 高性能组胜出算法， 在 AES-NI 硬件上吞吐量倍超 AES-GCM，并成为 IRTF CFRG 标准化草案目标。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_409_wu2013_aegis`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper sac2013-wu-preneel-aegis`）。
- **实测核心指标**：
  - `aes_mc_1byte_out`: `[2, 1, 1, 3]`
  - `aes_aead_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **Rocca-S 6G AEAD 256-bit 标签与承诺边界**：Rocca-S 采用并行 AES-NI 轮函数与 256-bit 标签，复现时须区分 Nonce 遵守模型、Nonce 误用模型与多密钥承诺（CMT-1/CMT-4）攻击边界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sac2013-wu-preneel-aegis
symagent repro-paper sac2013-wu-preneel-aegis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
