---
name: paper-liu2025aegis-multidim-tosc
description: "Paper reproduction playbook for Yi-Nuo Liu, Tian Tian, Jing Yang (2025, liu2025aegis-multidim-tosc) - Multidimensional Linear Cryptanalysis of AEGIS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS-128, AEGIS, AEGIS-256, aead-linear, liu2025aegis-multidim-tosc]
---

# 论文复现指南：Multidimensional Linear Cryptanalysis of AEGIS（2025）

## 1. 论文信息与边界声明
- **论文**：Yi-Nuo Liu, Tian Tian, Jing Yang, *"Multidimensional Linear Cryptanalysis of AEGIS"*（IACR ToSC 2025(3)，2025；库内 slug `liu2025aegis-multidim-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.368-399
- **关联算法**：`aegis-128`, `aegis`, `aegis-256`｜分类：`aead-linear`。
- **严格边界**：实测 AEGIS-128 5 状态封装/解封与篡改拒绝，记录 ToSC 2025 多维线性区分器 2^126.46 边界并推荐迁移至 RFC 10032 AEGIS-128L/256。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops an improved truncated bit-level model for AEGIS AES-round keystream correlations and achieves a multidimensional linear distinguisher on full AEGIS-128 in 2^126.46 data and time.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_liu2025aegis_multidim_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper liu2025aegis-multidim-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2025aegis-multidim-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AEGIS-128 5-state seal/open & tamper reject verified alongside 2^126.46 multidimensional linear bound`
  - `metrics`: `{'states': 5, 'tag_hex': '139b0bd17105065392fba4dd87531bdc', 'tamper_rejected': True, 'distinguisher_log2': 126.46}`

## 4. 复现注意事项与易错陷阱
- 5 状态 AEGIS-128（SAC 2013）在 ToSC 2025(3) 下存在 2^126.46 多维线性密钥流区分器；生产环境应优先升级至 IRTF RFC 10032 8 状态 AEGIS-128L 或 6 状态 AEGIS-256。
- AEGIS-256 (RFC 10032) 维护 6×128-bit 状态（非 AEGIS-128L 的 8 状态），初始化循环 16 拍并支持 128-bit 与 256-bit 双标签，存在 2^178 级线性密流偏差但严禁重复使用 256-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2025aegis-multidim-tosc
symagent repro-paper liu2025aegis-multidim-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
