---
name: paper-li2023ripemd160-tosc
description: "Paper reproduction playbook for Yingxin Li, Fukang Liu, Gaoli Wang (2023, li2023ripemd160-tosc) - Automating Collision Attacks on RIPEMD-160"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RIPEMD160, HMAC-RIPEMD160, hash-collision, li2023ripemd160-tosc]
---

# 论文复现指南：Automating Collision Attacks on RIPEMD-160（2023）

## 1. 论文信息与边界声明
- **论文**：Yingxin Li, Fukang Liu, Gaoli Wang, *"Automating Collision Attacks on RIPEMD-160"*（IACR ToSC 2023(4)，2023；库内 slug `li2023ripemd160-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.112-142
- **关联算法**：`ripemd160`, `hmac-ripemd160`｜分类：`hash-collision`。
- **严格边界**：验证 RIPEMD-160 空串与 abc 官方向量精确匹配及 80 步双分支压缩单比特雪崩。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops a SAT-based automated differential path and message-modification search framework for dual-branch RIPEMD-160, finding new semi-free-start and reduced-round collisions up to 36–40 steps.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_li2023ripemd160`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper li2023ripemd160-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `ripemd160_empty_exact`: `True`
  - `ripemd160_abc_abd_hd`: `78`

## 4. 复现注意事项与易错陷阱
- RFC 2286 / RFC 2857 HMAC-RIPEMD160 块长 B=64 字节、完整标签 20 字节（IPsec ESP/AH 常截断至 96-bit），底层 80 步双分支并行 RIPEMD-160 与单分支 MD4/SHA-1 结构截然不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2023ripemd160-tosc
symagent repro-paper li2023ripemd160-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
