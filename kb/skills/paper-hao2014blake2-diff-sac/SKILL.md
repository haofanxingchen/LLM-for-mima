---
name: paper-hao2014blake2-diff-sac
description: "Paper reproduction playbook for Yonglin Hao, Dongxia Bai, Leibo Li (2014, hao2014blake2-diff-sac) - Boomerang and Differential Analysis of Round-Reduced BLAKE2s and BLAKE2b Keyed Compression"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2B-MAC, BLAKE2S-MAC, boomerang, hao2014blake2-diff-sac]
---

# 论文复现指南：Boomerang and Differential Analysis of Round-Reduced BLAKE2s and BLAKE2b Keyed Compression（2014）

## 1. 论文信息与边界声明
- **论文**：Yonglin Hao, Dongxia Bai, Leibo Li, *"Boomerang and Differential Analysis of Round-Reduced BLAKE2s and BLAKE2b Keyed Compression"*（SAC 2014 (LNCS 8781)，2014；库内 slug `hao2014blake2-diff-sac`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-13051-4_11
- **关联算法**：`blake2b-mac`, `blake2s-mac`｜分类：`boomerang`。
- **严格边界**：BLAKE2s-MAC full 10r keyed diffusion

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_hao2014blake2_diff_sac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hao2014blake2-diff-sac`）。
- **实测核心指标**：
  - `paper_slug`: `hao2014blake2-diff-sac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE2s-MAC full 10-round keyed differential avalanche verified`
  - `metrics`: `{'hamming_distance_256': 123}`

## 4. 复现注意事项与易错陷阱
- BLAKE2b-MAC (RFC 7693) 将密钥字节数 kk 写入参数块 P[0] 并零填充密钥为 128B 首消息块，因此不同长度但前缀补零相同的密钥天然域分离。
- BLAKE2s-MAC (RFC 7693) 最大支持 32B 密钥并填充为 64B 首块，受末块取反标志 f0=0xFFFFFFFF 保护而免疫长度扩展攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hao2014blake2-diff-sac
symagent repro-paper hao2014blake2-diff-sac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
