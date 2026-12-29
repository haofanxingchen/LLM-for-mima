---
name: paper-morris2014sr-shuffle-eurocrypt
description: "Paper reproduction playbook for Ben Morris, Phillip Rogaway (2014, morris2014sr-shuffle-eurocrypt) - Sometimes-Recurse Shuffle: Almost-Random Permutations in Logarithmic Expected Time"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, fpe-small-domain, morris2014sr-shuffle-eurocrypt]
---

# 论文复现指南：Sometimes-Recurse Shuffle: Almost-Random Permutations in Logarithmic Expected Time（2014）

## 1. 论文信息与边界声明
- **论文**：Ben Morris, Phillip Rogaway, *"Sometimes-Recurse Shuffle: Almost-Random Permutations in Logarithmic Expected Time"*（EUROCRYPT 2014，2014；库内 slug `morris2014sr-shuffle-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-55220-5_18
- **关联算法**：`aes-ff1`｜分类：`fpe-small-domain`。
- **严格边界**：核验十六进制任意基数可调 AES-FF1 加解密往返，对比 Sometimes-Recurse 渐近小域界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs the Sometimes-Recurse shuffle achieving nearly optimal small-domain permutation security beyond the birthday bound of classical Feistel FPE modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_morris2014sr_shuffle_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper morris2014sr-shuffle-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `morris2014sr-shuffle-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Arbitrary-radix (base-16) tweakable FPE round-trip verified alongside Sometimes-Recurse bounds`
  - `metrics`: `{'radix': 16, 'ct_hex_str': '2062079d44101139'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper morris2014sr-shuffle-eurocrypt
symagent repro-paper morris2014sr-shuffle-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
