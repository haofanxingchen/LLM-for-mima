---
name: paper-li2026-dizy-tpp-stream
description: "Paper reproduction playbook for Zhengting Li, Lin Ding, Xinhai Wang, Zheng Wu (2026, eprint-2026-1788) - Cryptanalysis of the DIZY Stream Cipher with Provable Security"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-G, eprint-2026-1788]
---

# 论文复现指南：Cryptanalysis of the DIZY Stream Cipher with Provable Security（2026）

## 1. 论文信息与边界声明
- **论文**：Zhengting Li, Lin Ding, Xinhai Wang, Zheng Wu, *"Cryptanalysis of the DIZY Stream Cipher with Provable Security"*（ePrint 2026/1788，2026；分类 `1.1-G`；库内 slug `eprint-2026-1788`）。
- **原始链接**：https://eprint.iacr.org/2026/1788
- **研究领域与目标原语**：结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）｜关联算法：`present`。
- **严格边界**：在 16-bit 截断伪随机置换（TPP）小状态流密码原型上由 4 字节截断输出唯一恢复切片内密钥；属缩减规模原理验证。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `结构攻击、相关密钥、滑移、双团与猜测确定（Structural / RK / Slide / Biclique / Autoguess）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：With the increasing deployment of resource-constrained devices in daily life, ultra-lightweight ciphers become a necessity to tackle the security and privacy concerns in resource-constrained devices. In 2023, G\"{u}l and Kara studied the question of how to design a secure ultra-lightweight stream cipher with a small internal state, and introduced a new small-state stream cipher called DIZY. The cipher utilizes Truncated Pseudorandom Permutations (TPP) and has a provable security in the indistinguishability model. It consists of two versions, called DIZY-128 with a 128-bit key and DIZY-80 with an 80-bit key, respectively. In this paper, effective key recovery attacks on DIZY-80 and DIZY-128 are proposed. Both attacks leverage the weakness of DIZY that the attacker can easily reach a weak state in the middle of the initialization using chosen IVs. Based on constructing Hellman tables, the key recovery attacks on DIZY-80 and DIZY-128 are further improved. The cryptanalytic results show that DIZY-80/DIZY-128 can only provide a 65/86-bit security level against the key recovery attack, while it is claimed to provide an 80/112-bit security level by the designers. Finally, an improved variant of DIZY, called DIZYa, is proposed. The analysis on DIZYa shows that the improved variant can provide better security resistance against all known attacks including our attacks on DIZY, while maintaining the commendable characteristics of DIZY. This makes DIZYa a more suitable small-state stream cipher choice for resource-constrained devices like RFID tags.
- **知识库审校注记**：ePrint 搜索自动采集（2026-08-24，keyword=key recovery/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_361_li2026_dizy_tpp`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-1788`）。
- **实测核心指标**：
  - `tpp_outputs_hex`: `["0xf7", "0x9", "0x10", "0x89"]`
  - `unique_key_recovered_in_slice`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **攻击前提与密钥空间边界**：滑移、不变子空间与弱密钥攻击强依赖特定轮常量或弱密钥子集；双团（Biclique）仅提供相对穷举的常数比特加速（如 1–2 bit），不可误述为实用级破解。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1788
symagent repro-paper eprint-2026-1788 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
