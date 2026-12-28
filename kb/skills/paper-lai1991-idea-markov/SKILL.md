---
name: paper-lai1991-idea-markov
description: "Paper reproduction playbook for Xuejia Lai, James L. Massey, Sean Murphy (1991, lai1991idea) - Markov Ciphers and Differential Cryptanalysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, IDEA, 1.3-design, lai1991idea]
---

# 论文复现指南：Markov Ciphers and Differential Cryptanalysis（1991）

## 1. 论文信息与边界声明
- **论文**：Xuejia Lai, James L. Massey, Sean Murphy, *"Markov Ciphers and Differential Cryptanalysis"*（EUROCRYPT 1991 (LNCS 547, pp. 17-38)，1991；库内 slug `lai1991idea`）。
- **原始链接**：https://doi.org/10.1007/3-540-46416-6_2
- **关联算法**：`idea`｜分类：`1.3/design`。
- **严格边界**：严格边界：验证 IDEA 8.5 轮官方标准测试向量与全零弱密钥行为（Lai-Massey 三代数群混合结构）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes the theory of Markov ciphers for differential cryptanalysis and introduces the Improved Proposed Encryption Standard (IPES), standardized as the 8.5-round 64-bit block cipher IDEA.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_501_lai1991_idea`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lai1991idea`）。
- **实测核心指标**：
  - `idea_official_kat_ok`: `True`
  - `idea_all_zero_weak_key_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- IDEA 模 2^16+1 乘法中 0 代表 2^16（65536），且第 8 轮末不交换中间两字、第 9 半轮单独输出变换；全 8.5 轮窄双团（2^126.1）仅为理论略快于穷举，远非实用破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lai1991idea
symagent repro-paper lai1991idea --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
