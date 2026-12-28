---
name: paper-wu2013aegis-sac
description: "Paper reproduction playbook for Hongjun Wu, Bart Preneel (2013, wu2013aegis-sac) - AEGIS: A Fast Authenticated Encryption Algorithm (AEGIS-128, AEGIS-128L, AEGIS-256)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS-256, AEGIS, aead-aes-round, wu2013aegis-sac]
---

# 论文复现指南：AEGIS: A Fast Authenticated Encryption Algorithm (AEGIS-128, AEGIS-128L, AEGIS-256)（2013）

## 1. 论文信息与边界声明
- **论文**：Hongjun Wu, Bart Preneel, *"AEGIS: A Fast Authenticated Encryption Algorithm (AEGIS-128, AEGIS-128L, AEGIS-256)"*（SAC 2013 (LNCS 8282)，2013；库内 slug `wu2013aegis-sac`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-43414-7_17
- **关联算法**：`aegis-256`, `aegis`｜分类：`aead-aes-round`。
- **严格边界**：Exact AEGIS-256 RFC 10032 Appendix A.3 TV1 128-bit tag verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_wu2013aegis_sac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper wu2013aegis-sac`）。
- **实测核心指标**：
  - `paper_slug`: `wu2013aegis-sac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AEGIS-256 6-state parallel AES-round AEAD SAC 2013/RFC TV1 verified bit-exact`
  - `metrics`: `{'ct': '754fc3d8c973246dcc6d741412a4b236', 'tag128': '3fe91994768b332ed7f570a19ec5896e'}`

## 4. 复现注意事项与易错陷阱
- AEGIS-256 (RFC 10032) 维护 6×128-bit 状态（非 AEGIS-128L 的 8 状态），初始化循环 16 拍并支持 128-bit 与 256-bit 双标签，存在 2^178 级线性密流偏差但严禁重复使用 256-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2013aegis-sac
symagent repro-paper wu2013aegis-sac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
