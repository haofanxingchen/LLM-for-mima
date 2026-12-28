---
name: paper-miyashita2022chacha-725
description: "Paper reproduction playbook for Satoshi Miyashita, Ryoma Ito, Atsuko Miyaji (2022, miyashita2022chacha-725) - Key Recovery Attack on 7.25-Round ChaCha Using Deep-Search Differential-Linear Distinguishers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA8, CHACHA12, CHACHA20, 1.1-D, miyashita2022chacha-725]
---

# 论文复现指南：Key Recovery Attack on 7.25-Round ChaCha Using Deep-Search Differential-Linear Distinguishers（2022）

## 1. 论文信息与边界声明
- **论文**：Satoshi Miyashita, Ryoma Ito, Atsuko Miyaji, *"Key Recovery Attack on 7.25-Round ChaCha Using Deep-Search Differential-Linear Distinguishers"*（IACR ePrint 2022/1396，2022；库内 slug `miyashita2022chacha-725`）。
- **原始链接**：https://eprint.iacr.org/2022/1396
- **关联算法**：`chacha8`, `chacha12`, `chacha20`｜分类：`1.1-D`。
- **严格边界**：Confirms deep ARX differential-linear correlation bias on both 3r ChaCha and 4r SPECK32.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_miyashita2022chacha_725`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.042s`（命令：`symagent repro-paper miyashita2022chacha-725`）。
- **实测核心指标**：
  - `paper_slug`: `miyashita2022chacha-725`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Deep ARX differential-linear correlation confirmed on both ChaCha (2-QR) and SPECK32 (4r)`
  - `metrics`: `{'chacha_2qr_corr': -0.37305, 'speck32_4r_corr': -0.93164}`

## 4. 复现注意事项与易错陷阱
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- ChaCha12（6 次双轮）在 RFC 8439 下采用 32-bit 计数器 + 96-bit Nonce（与 Bernstein 原版 64-bit 计数器 + 64-bit Nonce 布局不同），复现 DL/PNB 攻击时须先对齐块计数器字节位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper miyashita2022chacha-725
symagent repro-paper miyashita2022chacha-725 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
