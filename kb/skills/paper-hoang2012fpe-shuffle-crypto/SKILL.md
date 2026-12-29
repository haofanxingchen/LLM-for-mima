---
name: paper-hoang2012fpe-shuffle-crypto
description: "Paper reproduction playbook for Viet Tung Hoang, Ben Morris, Phillip Rogaway (2012, hoang2012fpe-shuffle-crypto) - An Enciphering Scheme Based on a Card Shuffle"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, fpe-small-domain, hoang2012fpe-shuffle-crypto]
---

# 论文复现指南：An Enciphering Scheme Based on a Card Shuffle（2012）

## 1. 论文信息与边界声明
- **论文**：Viet Tung Hoang, Ben Morris, Phillip Rogaway, *"An Enciphering Scheme Based on a Card Shuffle"*（CRYPTO 2012，2012；库内 slug `hoang2012fpe-shuffle-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-32009-5_1
- **关联算法**：`aes-ff1`｜分类：`fpe-small-domain`。
- **严格边界**：现场实现 12 轮 Swap-or-Not 洗牌网络并在 N=16 小域上验证严格可逆双射。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Swap-or-Not, the first small-domain FPE construction achieving full CCA security even when the adversary queries nearly the entire domain.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_hoang2012fpe_shuffle_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hoang2012fpe-shuffle-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `hoang2012fpe-shuffle-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Swap-or-Not card-shuffle small-domain FPE exact bijectivity & invertibility verified on N=16`
  - `metrics`: `{'domain_size': 16, 'rounds': 12, 'bijective': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hoang2012fpe-shuffle-crypto
symagent repro-paper hoang2012fpe-shuffle-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
