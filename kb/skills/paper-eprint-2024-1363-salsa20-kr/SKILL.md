---
name: paper-eprint-2024-1363-salsa20-kr
description: "Paper reproduction playbook for Improved Key Recovery Attacks on Reduced-Round Salsa20 (2024, eprint-2024-1363): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Salsa20, differential-linear, ARX, held-out, stream-cipher, eprint-2024-1363]
---

# 论文复现指南：Salsa20 缩减轮 3 轮 DL 峰值发现、Held-Out 复核与 QR 轨迹（2024）

## 1. 论文信息与边界声明
- **论文**：Sabyasachi Dey, Gregor Leander, Nitin Kumar Sharma, *"Improved Key Recovery Attacks on Reduced-Round Salsa20"*（ePrint 2024/1363, 2024；分类 `1.1-F`；库内 slug `eprint-2024-1363`）。
- **原始链接**：https://eprint.iacr.org/2024/1363
- **严格边界**：验证 Salsa20 QR 差分轨迹并在 3 轮 Salsa20 上完成 512 比特 DL 峰值发现与独立 held-out 种子（4096 样本）确认；不含 8 轮完整 Salsa20 密钥恢复。

## 2. 核心方法与建模要点
- **Salsa20 ARX 结构**：Salsa20 每轮以 4 个并行 Quarter-Round（旋转常数为 7, 9, 13, 18）交错更新列与行。对 Nonce 字最高位注入差分可在低轮穿过模加保持极强输出比特相关性。
- **两阶段实证**：(1) 用 `stream_qr.search('salsa20')` 验证 Salsa20 单 QR 差分轨迹（`-3.0`）；(2) 在 3 轮 Salsa20 上用探索种子全扫 512 输出比特找到峰值 `(word=3, bit=15)`，再切换独立 held-out 种子（`seed=777`, 4096 样本）复核确认 **`corr = 0.9961`（$z = 63.75$）**。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.387s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-1363`
- **salsa20_qr_log2**：`-3.0`
- **salsa20_3r_dl_word**：`3`
- **salsa20_3r_dl_bit**：`15`
- **salsa20_3r_heldout_corr**：`0.9961`
- **salsa20_3r_heldout_z**：`63.75`

## 4. 易错陷阱与方法边界
- Salsa20 首轮为列轮、偶轮为行轮，且常量位于矩阵主对角线（索引 0, 5, 10, 15），与 ChaCha20 布局不同。
- 3 轮接近 1.0 的相关性在 4–5 轮后会随跨行列扩散骤降，8 轮密钥恢复需配合大量 PNB 统计筛选。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-1363 --json`
- [stream_qr.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_qr.py)
- [paper_repro_batch2.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_batch2.py)
