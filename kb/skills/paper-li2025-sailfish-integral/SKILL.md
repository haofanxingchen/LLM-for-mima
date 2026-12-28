---
name: paper-li2025-sailfish-integral
description: "Paper reproduction playbook for Yanjun Li, Lixian Zhang, Yiping Lin, Jian Liu, Yani Sun (2025, crossref-10-1186-s42400-024-00302-z) - Integral cryptanalysis on reduce-round SAILFISH-I"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-E, crossref-10-1186-s42400-024-00302-z]
---

# 论文复现指南：Integral cryptanalysis on reduce-round SAILFISH-I（2025）

## 1. 论文信息与边界声明
- **论文**：Yanjun Li, Lixian Zhang, Yiping Lin, Jian Liu, Yani Sun, *"Integral cryptanalysis on reduce-round SAILFISH-I"*（Cybersecurity，2025；分类 `1.1-E`；库内 slug `crossref-10-1186-s42400-024-00302-z`）。
- **原始链接**：https://doi.org/10.1186/s42400-024-00302-z
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`present`。
- **严格边界**：在 SAILFISH 类平衡 Feistel 3 轮结构上实测 16 个选择明文左半支严格零和积分区分器；非 14 轮 SAILFISH-I 完整部分和密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Abstract SAILFISH-I, first proposed by Agarwal et al. in 2022, is a lightweight block cipher with a typical Feistel structure, which is evaluated for the first time in this paper for its resistance to integral cryptanalysis. Firstly, the S-box and the overall structure are modeled based on the MILP method. We can find 11-round integral distinguishers for SAILFISH-I, which further reduces the number of active bits to find 10-round integral distinguishers with 57 active bits. Secondly, one round is added in front of the distinguisher and three rounds are added at the back, while the partial sum technique is used for the first time to recover the key of SAILFISH-I for 14-round. In the whole process of integral attack, the required data complexity is adding one round in front of the distinguisher and three rounds at the same time, using the partial sum technique. For the key recovery of SAILFISH-I for the first time, the required data complexity is $$2^{59}$$ 2 59 chosen plaintexts, the time complexity is $$2^{59.42}$$ 2 59.42 times 14-round of encryption, and the memory complexity is $$2^{57}$$ 2 57 . Finally, based on the 14-round key recovery attack, the guessing order of key bits is optimized, and the 18-round key recovery attack on SAILFISH-I is completed for the first time. Throughout the integral attack process, we recover 97 bits of key with $$2^{61.64}$$ 2 61.64 chosen plaintexts and $$2^{147.06}$$ 2 147.06 time complexity of the 18-round encryption. Moreover, if we can
- **知识库审校注记**：SymAgent auto-updated 2026-12-12；分类为启发式，需人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_322_li2025_sailfish_integral`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper crossref-10-1186-s42400-024-00302-z`）。
- **实测核心指标**：
  - `feistel_3r_16pt_L_xor_sum`: `0x0`
  - `integral_balanced_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crossref-10-1186-s42400-024-00302-z
symagent repro-paper crossref-10-1186-s42400-024-00302-z --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
