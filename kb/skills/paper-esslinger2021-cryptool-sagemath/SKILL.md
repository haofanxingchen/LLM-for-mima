---
name: paper-esslinger2021-cryptool-sagemath
description: "Paper reproduction playbook for Bernhard Esslinger (2021, cryptool2021) - Learning and Experiencing Cryptography with CrypTool and SageMath"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, DES, PRESENT, 1.1-A, cryptool2021]
---

# 论文复现指南：Learning and Experiencing Cryptography with CrypTool and SageMath（2021）

## 1. 论文信息与边界声明
- **论文**：Bernhard Esslinger, *"Learning and Experiencing Cryptography with CrypTool and SageMath"*（Book / CrypTool，2021；分类 `1.1-A`；库内 slug `cryptool2021`）。
- **原始链接**：https://www.cryptool.org/
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`aes, des, present`。
- **严格边界**：教学级对称密码参考向量跨算法一致性核验（AES-128 FIPS-197、DES 标准向量、PRESENT-80 官方向量）；属教学基线而非新攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `aes, des, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：已核验元数据与技术摘要（Book / CrypTool, 2021），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_252_cryptool2021_edu`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cryptool2021`）。
- **实测核心指标**：
  - `aes_ok`: `True`
  - `des_ok`: `True`
  - `present_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **DES 6→4 S 盒位序陷阱**：必须按外侧 2 比特定行 `((x>>4)&2)|(x&1)`、中间 4 比特定列 `(x>>1)&0xF` 查表，直接按 0..63 线性下标会导致 DDT/LAT 完全错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cryptool2021
symagent repro-paper cryptool2021 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
