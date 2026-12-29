---
name: paper-gueron2012sha512-224-fips1804
description: "Paper reproduction playbook for Shay Gueron, Simon Johnson, Jesse Walker (2012, gueron2012sha512-224-fips1804) - SHA-512/224 and SHA-512/256: 64-Bit Native Truncated SHA-2 Variants Immune to Length Extension"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA512-224, SHA512-256, hash-arx, gueron2012sha512-224-fips1804]
---

# 论文复现指南：SHA-512/224 and SHA-512/256: 64-Bit Native Truncated SHA-2 Variants Immune to Length Extension（2012）

## 1. 论文信息与边界声明
- **论文**：Shay Gueron, Simon Johnson, Jesse Walker, *"SHA-512/224 and SHA-512/256: 64-Bit Native Truncated SHA-2 Variants Immune to Length Extension"*（IEEE ITNG 2011 / NIST FIPS 180-4 §5.3.6，2012；库内 slug `gueron2012sha512-224-fips1804`）。
- **原始链接**：https://doi.org/10.1109/ITNG.2011.158
- **关联算法**：`sha512-224`, `sha512-256`｜分类：`hash-arx`。
- **严格边界**：FIPS 180-4 SHA-512/224 official vectors & IV check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_gueron2012sha512_224_fips1804`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper gueron2012sha512-224-fips1804`）。
- **实测核心指标**：
  - `paper_slug`: `gueron2012sha512-224-fips1804`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FIPS 180-4 §5.3.6.1 SHA-512/224 official vectors and 288-bit hidden-capacity IV verified`
  - `metrics`: `{'abc': '4634270f707b6a54...'}`

## 4. 复现注意事项与易错陷阱
- SHA-512/224 (FIPS 180-4 §5.3.6.1) 保留 288-bit 隐藏内部状态彻底杜绝长度扩展攻击，其专用 IV 与 SHA-512/SHA-384/SHA-512/256 彼此严格域隔离。
- SHA-512/256 (FIPS 180-4 §5.3.6.2) 在 64 位处理器上吞吐显著高于 SHA-256 且天然免疫长度扩展攻击，但其专用 IV 与 SHA-512 截断前 256 位完全不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gueron2012sha512-224-fips1804
symagent repro-paper gueron2012sha512-224-fips1804 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
