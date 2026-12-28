---
name: paper-wallen2003lac-add
description: "Paper reproduction playbook for Johan Wallén (2003, wallen2003lac-add) - Linear Approximations of Addition Modulo 2^n (Exact O(n) Automaton)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA8, CHACHA12, SALSA20-12, SPECK, SIPHASH-1-3, 1.1-C, wallen2003lac-add]
---

# 论文复现指南：Linear Approximations of Addition Modulo 2^n (Exact O(n) Automaton)（2003）

## 1. 论文信息与边界声明
- **论文**：Johan Wallén, *"Linear Approximations of Addition Modulo 2^n (Exact O(n) Automaton)"*（FSE 2003 (LNCS 2887)，2003；库内 slug `wallen2003lac-add`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-39887-5_20
- **关联算法**：`chacha8`, `chacha12`, `salsa20-12`, `speck`, `siphash-1-3`｜分类：`1.1-C`。
- **严格边界**：Exhaustively verifies O(n) Wallen LAC+ and Lipmaa-Moriai XDP+ against 2^(2n) truth tables (48/48 exact).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_wallen2003lac_add`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper wallen2003lac-add`）。
- **实测核心指标**：
  - `paper_slug`: `wallen2003lac-add`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Wallen O(n) LAC+ & Lipmaa-Moriai XDP+ verified exact vs 2^(2n) truth tables`
  - `metrics`: `{'xdp_exact': '24/24', 'lac_exact': '24/24'}`

## 4. 复现注意事项与易错陷阱
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- ChaCha12（6 次双轮）在 RFC 8439 下采用 32-bit 计数器 + 96-bit Nonce（与 Bernstein 原版 64-bit 计数器 + 64-bit Nonce 布局不同），复现 DL/PNB 攻击时须先对齐块计数器字节位。
- Salsa20/12 (eSTREAM Profile 1) 采用 64-bit Nonce + 64-bit 块计数器及 (7,9,13,18) 旋转量（与 ChaCha 的 (16,12,8,7) 及矩阵排列完全不同），128-bit 密钥须切换常量 tau。
- SipHash-1-3 每 8 字节消息块仅执行 1 轮压缩 SipRound、末态执行 3 轮终止 SipRound，末块高位字节须准确编码 len(msg) mod 256，输出为 64-bit 小端标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wallen2003lac-add
symagent repro-paper wallen2003lac-add --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
