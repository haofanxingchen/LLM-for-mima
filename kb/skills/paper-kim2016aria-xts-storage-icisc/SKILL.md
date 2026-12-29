---
name: paper-kim2016aria-xts-storage-icisc
description: "Paper reproduction playbook for Jongsung Kim, Donghoon Chang, Seokhie Hong (2016, kim2016aria-xts-storage-icisc) - Hardware-Efficient ARIA-XTS Tweakable Disk Encryption Exploiting Involutive SPN Reuse"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA-XTS, ARIA, block-mode, kim2016aria-xts-storage-icisc]
---

# 论文复现指南：Hardware-Efficient ARIA-XTS Tweakable Disk Encryption Exploiting Involutive SPN Reuse（2016）

## 1. 论文信息与边界声明
- **论文**：Jongsung Kim, Donghoon Chang, Seokhie Hong, *"Hardware-Efficient ARIA-XTS Tweakable Disk Encryption Exploiting Involutive SPN Reuse"*（ICISC 2016 / KS X 1213 Storage Profile，2016；库内 slug `kim2016aria-xts-storage-icisc`）。
- **原始链接**：https://eprint.iacr.org/2016/1048
- **关联算法**：`aria-xts`, `aria`｜分类：`block-mode`。
- **严格边界**：ARIA-256-XTS 64B dual-key CTS round-trip

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_kim2016aria_xts_storage_icisc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper kim2016aria-xts-storage-icisc`）。
- **实测核心指标**：
  - `paper_slug`: `kim2016aria-xts-storage-icisc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ARIA-256-XTS (64B dual key) CTS storage round-trip verified`
  - `metrics`: `{'data_len': 37}`

## 4. 复现注意事项与易错陷阱
- ARIA-XTS (KS X 1213 / IEEE P1619) 复用对合 ARIA 分组引擎，须确保双密钥 K1≠K2 且单扇区数据单元不超过 2^20 块以防 XTS 生日界退化。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kim2016aria-xts-storage-icisc
symagent repro-paper kim2016aria-xts-storage-icisc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
