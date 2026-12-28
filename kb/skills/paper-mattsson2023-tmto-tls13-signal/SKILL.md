---
name: paper-mattsson2023-tmto-tls13-signal
description: "Paper reproduction playbook for John Preuß Mattsson (2023, eprint-2023-913) - Hidden Stream Ciphers and TMTO Attacks on TLS 1.3, DTLS 1.3, QUIC, and Signal"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.1-F, eprint-2023-913]
---

# 论文复现指南：Hidden Stream Ciphers and TMTO Attacks on TLS 1.3, DTLS 1.3, QUIC, and Signal（2023）

## 1. 论文信息与边界声明
- **论文**：John Preuß Mattsson, *"Hidden Stream Ciphers and TMTO Attacks on TLS 1.3, DTLS 1.3, QUIC, and Signal"*（ePrint 2023/913，2023；分类 `1.1-F`；库内 slug `eprint-2023-913`）。
- **原始链接**：https://eprint.iacr.org/2023/913
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`sha256`。
- **严格边界**：验证多目标 Biryukov–Shamir TMTO 曲线 TM²D²=N² 并在 12-bit 缩放棘轮状态上构建 Hellman 表实测成功逆向恢复目标状态。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Transport Layer Security (TLS) 1.3 and the Signal protocol are very important and widely used security protocols. We show that the key update function in TLS 1.3 and the symmetric key ratchet in Signal can be modeled as non-additive synchronous stream ciphers. This means that the efficient Time Memory Tradeoff Attacks for stream ciphers can be applied. The implication is that TLS 1.3, QUIC, DTLS 1.3, and Signal offer a lower security level against TMTO attacks than expected from the key sizes. We provide detailed analyses of the key update mechanisms in TLS 1.3 and Signal, illustrate the importance of ephemeral key exchange, and show that the process that DTLS 1.3 and QUIC use to calculate AEAD limits is flawed. We provide many concrete recommendations for the analyzed protocols.
- **知识库审校注记**：ePrint 搜索自动采集（2023-12-15，keyword=stream cipher/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_338_mattsson2023_tmto_tls13`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper eprint-2023-913`）。
- **实测核心指标**：
  - `tmto_scaled_n_bits`: `16`
  - `tmto_T_log2`: `12.0`
  - `hellman_table_12bit_recovered`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-913
symagent repro-paper eprint-2023-913 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
