---
name: paper-bellare2021blake3-prf-indiff
description: "Paper reproduction playbook for Mihir Bellare, Stefano Tessaro, Wei Dai (2021, bellare2021blake3-prf-indiff) - Indifferentiability and Multi-Mode PRF Security of BLAKE3 Keyed and KDF Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE3-KEYED, BLAKE3-KDF, provable-security, bellare2021blake3-prf-indiff]
---

# 论文复现指南：Indifferentiability and Multi-Mode PRF Security of BLAKE3 Keyed and KDF Modes（2021）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Stefano Tessaro, Wei Dai, *"Indifferentiability and Multi-Mode PRF Security of BLAKE3 Keyed and KDF Modes"*（IACR ePrint 2021/1407，2021；库内 slug `bellare2021blake3-prf-indiff`）。
- **原始链接**：https://eprint.iacr.org/2021/1407
- **关联算法**：`blake3-keyed`, `blake3-kdf`｜分类：`provable-security`。
- **严格边界**：BLAKE3 cross-mode domain-flag separation

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bellare2021blake3_prf_indiff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2021blake3-prf-indiff`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2021blake3-prf-indiff`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE3 multi-mode domain-flag separation (KEYED_HASH vs DERIVE_KEY) verified`
  - `metrics`: `{'domain_separated': True}`

## 4. 复现注意事项与易错陷阱
- BLAKE3-Keyed 模式必须将 32 字节密钥按小端 8 字直接载入链值，并在所有叶块、父节点与根节点压缩标志中置位 KEYED_HASH (1<<4)。
- BLAKE3 derive_key 必须严格分两阶段执行：先用 DERIVE_KEY_CONTEXT (1<<5) 对上下文串生成 32B 上下文密钥，再用 DERIVE_KEY_MATERIAL (1<<6) 压缩输入密钥材料。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2021blake3-prf-indiff
symagent repro-paper bellare2021blake3-prf-indiff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
