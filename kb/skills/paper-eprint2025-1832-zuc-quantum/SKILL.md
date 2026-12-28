---
name: paper-eprint2025-1832-zuc-quantum
description: "Paper reproduction playbook for Anik Basu Bhaumik, Suman Dutta, Siyi Wang, Anubhab Baksi, Kyungbae Jang, Amit Saha, Hwajeong Seo, Anupam Chattopadhyay (2025, eprint-2025-1832) - Can Quantum Break ZUC? Only with a Million Qubits and a Billion Years to Spare."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ZUC, stream-cipher, quantum, BCT, eprint-2025-1832]
---

- **严格边界**：对比 ZUC-128 与 ZUC-256 的 Grover 量子穷举查询资源下界（2^64 vs 2^128）并核验 ZUC 密钥流；非真实量子硬件。

# 论文复现指南：ZUC 量子安全边界与雪崩扩散审计（ePrint 2025/1832）

## 1. 论文信息与边界声明
- **论文**：Anik Basu Bhaumik, Suman Dutta, Siyi Wang, Anubhab Baksi, Kyungbae Jang, Amit Saha, Hwajeong Seo, Anupam Chattopadhyay, *"Can Quantum Break ZUC? Only with a Million Qubits and a Billion Years to Spare"*（ePrint 2025/1832，2025，库内 slug `eprint-2025-1832`，链接 `https://eprint.iacr.org/2025/1832`）。
- **复现边界**：ZUC S1 BCT uniformity (=6) + 1-bit IV avalanche diffusion check (128-bit keystream)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 评估 Grover 等量子密钥搜索对 ZUC 流密码的实际量子电路深度、量子比特数与 T-depth 代价，指出实用量子攻破仍需百万级量子比特与极长运行时间。
2. 底层安全性依托 ZUC S 盒强非线性/低回旋镖均匀度以及 32 拍初始化的快速 IV 雪崩扩散。

## 3. 平台复现思路与实测结果
- **复现思路**：验证 ZUC `S1` 精确 BCT 回旋镖均匀度（`BU=6`），并在完整 `ZucCipher` 上实测单比特 IV 翻转对 128-bit 输出密钥流的雪崩 Hamming 距离。
- **实测验证结果**（`symagent repro-paper eprint-2025-1832`）：
  - `s1_boomerang_uniformity`: `6`
  - `iv_1bit_avalanche_hamming`: `50`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 量子 Grover 仅提供平方根加速（$2^{k/2}$），且受限于可逆 S 盒电路深度与串联门代价。
- 单比特 IV 雪崩是必要扩散检验，不等价于正式安全证明。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1832
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bct_boomerang.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_376_bhaumik2025_quantum_zuc`｜命令：`symagent repro-paper eprint-2025-1832`
- **严格边界**：对比 ZUC-128 与 ZUC-256 的 Grover 量子穷举查询资源下界（2^64 vs 2^128）并核验 ZUC 密钥流；非真实量子硬件。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `zuc128_grover_log2`: `63.651`
  - `zuc256_grover_log2`: `127.651`
  - `zuc_ks_ok`: `True`
  - `verified`: `True`
