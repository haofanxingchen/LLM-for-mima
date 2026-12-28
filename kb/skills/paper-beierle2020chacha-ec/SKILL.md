---
name: paper-beierle2020chacha-ec
description: "Paper reproduction playbook for Christof Beierle, Gregor Leander, Yosuke Todo (2020, beierle2020chacha-ec) - New Properties of the ChaCha Permutation Family: Breaking 7-Round ChaCha8/12"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA8, CHACHA12, CHACHA20, 1.1-D, beierle2020chacha-ec]
---

# 论文复现指南：New Properties of the ChaCha Permutation Family: Breaking 7-Round ChaCha8/12（2020）

## 1. 论文信息与边界声明
- **论文**：Christof Beierle, Gregor Leander, Yosuke Todo, *"New Properties of the ChaCha Permutation Family: Breaking 7-Round ChaCha8/12"*（EUROCRYPT 2020 (LNCS 12106)，2020；库内 slug `beierle2020chacha-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-45721-1_25
- **关联算法**：`chacha8`, `chacha12`, `chacha20`｜分类：`1.1-D`。
- **严格边界**：Live fresh-key two-half differential-linear correlation sweep confirming reduced-round ChaCha bias.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_beierle2020chacha_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.035s`（命令：`symagent repro-paper beierle2020chacha-ec`）。
- **实测核心指标**：
  - `paper_slug`: `beierle2020chacha-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ChaCha 2-QR-round ARX differential-linear bias confirmed on fresh keys`
  - `metrics`: `{'best_z': 11.94, 'best_corr': -0.37305}`

## 4. 复现注意事项与易错陷阱
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- ChaCha12（6 次双轮）在 RFC 8439 下采用 32-bit 计数器 + 96-bit Nonce（与 Bernstein 原版 64-bit 计数器 + 64-bit Nonce 布局不同），复现 DL/PNB 攻击时须先对齐块计数器字节位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beierle2020chacha-ec
symagent repro-paper beierle2020chacha-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
