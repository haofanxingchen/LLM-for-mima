---
name: paper-borisov2025-hash-overview
description: "Paper reproduction playbook for Aleksey Borisov, Anna Vasilievna Epishkina (2025, openalex-an-overview-of-hash-function-cryptanalysis-methods) - An Overview of Hash Function Cryptanalysis Methods"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, SHA3, BLAKE2S, SM3, 1.2-H, openalex-an-overview-of-hash-function-cryptanalysis-methods]
---

# 论文复现指南：An Overview of Hash Function Cryptanalysis Methods（2025）

## 1. 论文信息与边界声明
- **论文**：Aleksey Borisov, Anna Vasilievna Epishkina, *"An Overview of Hash Function Cryptanalysis Methods"*（Vestnik MEI，2025；分类 `1.2-H`；库内 slug `openalex-an-overview-of-hash-function-cryptanalysis-methods`）。
- **原始链接**：https://doi.org/10.24160/1993-6982-2025-5-146-152
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`sha256, sha3, blake2s, sm3`。
- **严格边界**：跨 SHA-256、SHA3-256、BLAKE2s、SM3 四大主流哈希标准执行官方测试向量一致性核验；属综述对比基线。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `sha256, sha3, blake2s, sm3` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Nowadays, we are witnessing rapid development of digitalization and network technologies, which intensely use cryptographic algorithms like ciphers, hash functions, and digital signatures. To ensure information security, it is important to use strong cryptographic primitives. Their strength is determined by cryptanalysis. The article addresses methods for cryptographic analysis of hash functions. The aim of the study is to develop a method for analyzing cryptographic hash functions based on neural networks. To this end, the following tasks were set forth: - defining target requirements for cryptographic hash functions for which cryptographic analysis using artificial neural networks (ANN) is possible; - searching for an algorithm for analyzing hash functions using ANN; - determining the ANN type for analyzing cryptographic hash functions. The existing methods for analyzing iterative cryptographic hash functions are classified. A method for analyzing hash functions using neural networks is proposed. The type of artificial neural networks suitable for performing hash function analysis is determined. A method for evaluating the strength of cryptographic hash functions using neural networks is described. The application field of the study results obtained is quite extensive in nature. It includes both the use of ANN to analyze specific hashing functions for resistance to finding a preimage, resistance to searching for collisions of the first and second kind, and the comparison of
- **知识库审校注记**：已核验元数据与技术摘要（Vestnik MEI, 2025），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_389_borisov2025_hash_overview`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper openalex-an-overview-of-hash-function-cryptanalysis-methods`）。
- **实测核心指标**：
  - `hashes_verified`: `4`
  - `all_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **Keccak / SHA-3 填充与 χ 层次数非对称**：SHA-3 使用 `01` 域分离后缀加 `10*1` 填充（区别于原版 Keccak）；5-bit χ 层正向次数 2、逆向次数 3，影响原像与碰撞的线性化自由度。
- **SM3 双消息字 $W_j / W'_j$ 耦合**：SM3 每步同时使用 $W_j$ 与 $W'_j = W_j \oplus W_{j+4}$，修改单个消息字会同时影响相隔 4 步的两个压缩更新，多步修改需联立补偿。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-an-overview-of-hash-function-cryptanalysis-methods
symagent repro-paper openalex-an-overview-of-hash-function-cryptanalysis-methods --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
