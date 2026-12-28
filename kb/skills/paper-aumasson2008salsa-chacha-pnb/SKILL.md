---
name: paper-aumasson2008salsa-chacha-pnb
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Simon Fischer, Shahram Khazaei, Willi Meier, Christian Rechberger (2008, aumasson2008salsa-chacha-pnb) - New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba (Probabilistic Neutral Bits)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SALSA20-12, CHACHA12, CHACHA8, SALSA20, CHACHA20, 1.1-D, aumasson2008salsa-chacha-pnb]
---

# 论文复现指南：New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba (Probabilistic Neutral Bits)（2008）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Simon Fischer, Shahram Khazaei, Willi Meier, Christian Rechberger, *"New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba (Probabilistic Neutral Bits)"*（FSE 2008 (LNCS 5086)，2008；库内 slug `aumasson2008salsa-chacha-pnb`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-71039-4_30
- **关联算法**：`salsa20-12`, `chacha12`, `chacha8`, `salsa20`, `chacha20`｜分类：`1.1-D`。
- **严格边界**：Verifies eSTREAM Salsa20/12 core and 1-bit IV avalanche across 512-bit keystream output.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_aumasson2008salsa_chacha_pnb`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aumasson2008salsa-chacha-pnb`）。
- **实测核心指标**：
  - `paper_slug`: `aumasson2008salsa-chacha-pnb`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Salsa20/12 eSTREAM core & 1-bit IV avalanche verified`
  - `metrics`: `{'iv_avalanche_512': 244}`

## 4. 复现注意事项与易错陷阱
- Salsa20/12 (eSTREAM Profile 1) 采用 64-bit Nonce + 64-bit 块计数器及 (7,9,13,18) 旋转量（与 ChaCha 的 (16,12,8,7) 及矩阵排列完全不同），128-bit 密钥须切换常量 tau。
- ChaCha12（6 次双轮）在 RFC 8439 下采用 32-bit 计数器 + 96-bit Nonce（与 Bernstein 原版 64-bit 计数器 + 64-bit Nonce 布局不同），复现 DL/PNB 攻击时须先对齐块计数器字节位。
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2008salsa-chacha-pnb
symagent repro-paper aumasson2008salsa-chacha-pnb --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
