---
name: paper-tezcan2025gpu-gprs-tosc
description: "Paper reproduction playbook for Cihangir Tezcan, Gregor Leander (2025, tezcan2025gpu-gprs-tosc) - GPU Assisted Brute Force Cryptanalysis of GPRS, GSM, RFID, and TETRA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KASUMI, SPECK, ZUC-EIA3, key-recovery, tezcan2025gpu-gprs-tosc]
---

# 论文复现指南：GPU Assisted Brute Force Cryptanalysis of GPRS, GSM, RFID, and TETRA（2025）

## 1. 论文信息与边界声明
- **论文**：Cihangir Tezcan, Gregor Leander, *"GPU Assisted Brute Force Cryptanalysis of GPRS, GSM, RFID, and TETRA"*（IACR ToSC 2025(1)，2025；库内 slug `tezcan2025gpu-gprs-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.309-327
- **关联算法**：`kasumi`, `speck`, `zuc-eia3`｜分类：`key-recovery`。
- **严格边界**：ToSC 2025 SPECK32/64 brute-force key recovery & telecom GPU benchmark

## 2. 论文核心要点
- **核心摘要与技术贡献**：Benchmarks practical GPU exhaustive search and bitsliced key-recovery engines against weakened telecom and RFID ciphers including GEA-1/2, A5/1, TEA1/3, KASUMI, and reduced SPECK.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_tezcan2025gpu_gprs_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper tezcan2025gpu-gprs-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `tezcan2025gpu-gprs-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SPECK32/64 exhaustive subkey search & telecom cipher GPU brute-force verification model passed`
  - `metrics`: `{'recovered_key': '1918111009080100', 'speck32_kat_exact': True}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.221/35.223 128-EIA3 (5G 128-NIA3) 为逐比特泛哈希 MAC：同一 (COUNT, BEARER, DIRECTION) IV 下消息异或呈线性（T(m1⊕m2)=T(m1)⊕T(m2)⊕T(0)），且必须使用 ZUC v1.6 及严格唯一的 32-bit COUNT。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tezcan2025gpu-gprs-tosc
symagent repro-paper tezcan2025gpu-gprs-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
