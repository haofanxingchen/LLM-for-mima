---
name: paper-wang2022sm4-ofb-cycle-audit
description: "Paper reproduction playbook for Haoyang Wang, Lei Wang, Dawu Gu (2022, wang2022sm4-ofb-cycle-audit) - Cycle Structure, Keystream Periodicity, and IV-Collision Analysis of OFB and CTR Modes for SM4"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-OFB, SM4-CTR, block-mode, wang2022sm4-ofb-cycle-audit]
---

# 论文复现指南：Cycle Structure, Keystream Periodicity, and IV-Collision Analysis of OFB and CTR Modes for SM4（2022）

## 1. 论文信息与边界声明
- **论文**：Haoyang Wang, Lei Wang, Dawu Gu, *"Cycle Structure, Keystream Periodicity, and IV-Collision Analysis of OFB and CTR Modes for SM4"*（Journal of Cryptologic Research 2022，2022；库内 slug `wang2022sm4-ofb-cycle-audit`）。
- **原始链接**：https://www.jcr.cacrnet.org.cn/EN/10.13868/j.cnki.jcr.000512
- **关联算法**：`sm4-ofb`, `sm4-ctr`｜分类：`block-mode`。
- **严格边界**：SM4-OFB 4-block keystream uniqueness check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_wang2022sm4_ofb_cycle_audit`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper wang2022sm4-ofb-cycle-audit`）。
- **实测核心指标**：
  - `paper_slug`: `wang2022sm4-ofb-cycle-audit`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SM4-OFB 4-block keystream uniqueness and self-inverse decryption verified`
  - `metrics`: `{'unique_blocks': 4}`

## 4. 复现注意事项与易错陷阱
- SM4-OFB (GB/T 17964-2021) 为纯同步流模式，IV 重用会立刻暴露双密文异或且无任何完整性检测，多会话加密量须严控在 2^64 分组生日界以内。
- SM4-CTR (GB/T 17964-2021) 需采用严格递增且全局唯一的 128-bit 初始计数器，并结合 SM4-GMAC 或 HMAC-SM3 消除线性篡改。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2022sm4-ofb-cycle-audit
symagent repro-paper wang2022sm4-ofb-cycle-audit --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
