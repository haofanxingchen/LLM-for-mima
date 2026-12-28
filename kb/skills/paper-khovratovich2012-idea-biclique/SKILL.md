---
name: paper-khovratovich2012-idea-biclique
description: "Paper reproduction playbook for Dmitry Khovratovich, Gaëtan Leurent, Christian Rechberger (2012, khovratovich2012idea-biclique) - Narrow-Bicliques: Cryptanalysis of Full IDEA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, IDEA, 1.1-E, khovratovich2012idea-biclique]
---

# 论文复现指南：Narrow-Bicliques: Cryptanalysis of Full IDEA（2012）

## 1. 论文信息与边界声明
- **论文**：Dmitry Khovratovich, Gaëtan Leurent, Christian Rechberger, *"Narrow-Bicliques: Cryptanalysis of Full IDEA"*（EUROCRYPT 2012 (LNCS 7237, pp. 392-410)，2012；库内 slug `khovratovich2012idea-biclique`）。
- **原始链接**：https://eprint.iacr.org/2012/139
- **关联算法**：`idea`｜分类：`1.1/E`。
- **严格边界**：严格边界：验证 IDEA 16 组随机双向加解密与单比特密钥扰动在 52 个子密钥中的稀疏影响（窄双团划分基础），不含 2^126.1 全密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces narrow-biclique cryptanalysis and mounts the first single-key key-recovery attack on the full 8.5-round IDEA faster than exhaustive search (time 2^126.1, data 2^52).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_502_khovratovich2012_idea_biclique`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper khovratovich2012idea-biclique`）。
- **实测核心指标**：
  - `idea_roundtrip_16`: `16`
  - `single_bit_key_diff_subkeys_out_of_52`: `6`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- IDEA 模 2^16+1 乘法中 0 代表 2^16（65536），且第 8 轮末不交换中间两字、第 9 半轮单独输出变换；全 8.5 轮窄双团（2^126.1）仅为理论略快于穷举，远非实用破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper khovratovich2012idea-biclique
symagent repro-paper khovratovich2012idea-biclique --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
