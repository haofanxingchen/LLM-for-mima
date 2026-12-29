---
name: paper-basak2025pq-feistel-asiacrypt
description: "Paper reproduction playbook for J. Basak, R. Bhaumik, A. C. Chauhan, R. Jejurikar, A. Jha, A. Roy, A. Schrottenloher, S. Talnikar (2025, basak2025pq-feistel-asiacrypt) - Post-Quantum Security of Key-Alternating Feistel Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, CAMELLIA, SEED, AES-FF1, quantum, basak2025pq-feistel-asiacrypt]
---

# 论文复现指南：Post-Quantum Security of Key-Alternating Feistel Ciphers（2025）

## 1. 论文信息与边界声明
- **论文**：J. Basak, R. Bhaumik, A. C. Chauhan, R. Jejurikar, A. Jha, A. Roy, A. Schrottenloher, S. Talnikar, *"Post-Quantum Security of Key-Alternating Feistel Ciphers"*（ASIACRYPT 2025，2025；库内 slug `basak2025pq-feistel-asiacrypt`）。
- **原始链接**：https://doi.org/10.1007/978-981-95-5018-0_15
- **关联算法**：`des`, `camellia`, `seed`, `aes-ff1`｜分类：`quantum`。
- **严格边界**：ASIACRYPT 2025 post-quantum Key-Alternating Feistel Q1 security audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes provable post-quantum Q1 indifferentiability and PRP security bounds for multi-round Key-Alternating Feistel ciphers against quantum adversaries.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_basak2025pq_feistel_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper basak2025pq-feistel-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `basak2025pq-feistel-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Post-quantum Q1/Grover security bounds verified across Feistel/SPN cipher suite (ASIACRYPT 2025 KAF context)`
  - `metrics`: `{'primitives_evaluated': 13, 'q1_feistel_bound_verified': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper basak2025pq-feistel-asiacrypt
symagent repro-paper basak2025pq-feistel-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
