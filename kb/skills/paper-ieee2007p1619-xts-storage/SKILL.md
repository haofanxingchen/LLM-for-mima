---
name: paper-ieee2007p1619-xts-storage
description: "Paper reproduction playbook for IEEE Security in Storage Working Group (SISWG) (2007, ieee2007p1619-xts-storage) - IEEE Std 1619-2007 / NIST SP 800-38E: XTS-AES and Generic 128-Bit Cipher XTS Disk Encryption Architecture"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-XTS, ARIA-XTS, block-mode, ieee2007p1619-xts-storage]
---

# 论文复现指南：IEEE Std 1619-2007 / NIST SP 800-38E: XTS-AES and Generic 128-Bit Cipher XTS Disk Encryption Architecture（2007）

## 1. 论文信息与边界声明
- **论文**：IEEE Security in Storage Working Group (SISWG), *"IEEE Std 1619-2007 / NIST SP 800-38E: XTS-AES and Generic 128-Bit Cipher XTS Disk Encryption Architecture"*（IEEE Std 1619-2007 / ISO 10116，2007；库内 slug `ieee2007p1619-xts-storage`）。
- **原始链接**：https://doi.org/10.1109/IEEESTD.2008.4493450
- **关联算法**：`camellia-xts`, `aria-xts`｜分类：`block-mode`。
- **严格边界**：IEEE P1619 CTS length-preserving round-trip

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_ieee2007p1619_xts_storage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper ieee2007p1619-xts-storage`）。
- **实测核心指标**：
  - `paper_slug`: `ieee2007p1619-xts-storage`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IEEE P1619 length-preserving CTS round-trip verified on Camellia-XTS & ARIA-XTS`
  - `metrics`: `{'len_preserved': 23}`

## 4. 复现注意事项与易错陷阱
- Camellia-XTS (IEEE P1619) 要求 32B/64B 独立双密钥 (K1||K2) 与非整块 CTS 密文窃取，仅保障扇区机密性而不防存储重放/块替换，需配合 dm-integrity。
- ARIA-XTS (KS X 1213 / IEEE P1619) 复用对合 ARIA 分组引擎，须确保双密钥 K1≠K2 且单扇区数据单元不超过 2^20 块以防 XTS 生日界退化。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ieee2007p1619-xts-storage
symagent repro-paper ieee2007p1619-xts-storage --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
