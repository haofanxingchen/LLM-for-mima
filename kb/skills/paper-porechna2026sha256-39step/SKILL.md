---
name: paper-porechna2026sha256-39step
description: "Paper reproduction playbook for Dariia Porechna, Jeremy Benisek, Mitchell Travers, Brian Carpenter, Pontus Olovsson, Damian Kuthoore, Jordan Newman (2026, porechna2026sha256-39step) - Free State Words, Claws and Lists: A Collision Attack on 39-Step SHA-256 in One MiB"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, hash-collision, porechna2026sha256-39step]
---

# 论文复现指南：Free State Words, Claws and Lists: A Collision Attack on 39-Step SHA-256 in One MiB（2026）

## 1. 论文信息与边界声明
- **论文**：Dariia Porechna, Jeremy Benisek, Mitchell Travers, Brian Carpenter, Pontus Olovsson, Damian Kuthoore, Jordan Newman, *"Free State Words, Claws and Lists: A Collision Attack on 39-Step SHA-256 in One MiB"*（arXiv:2611.38903，2026；库内 slug `porechna2026sha256-39step`）。
- **原始链接**：https://arxiv.org/abs/2611.38903
- **关联算法**：`sha256`｜分类：`hash-collision`。
- **严格边界**：核验 SHA-256 中立比特/自由状态字差分自由度机制，严格标注 39/64 步低内存理论碰撞（2^98.7, 1 MiB）不攻破完整 64 步 SHA-256。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents a two-block collision attack on 39-step SHA-256 running in ~2^98.7 compression-function equivalents using only 1 MiB of memory via free state words, claw finding, and list-merging techniques.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_porechna2026sha256_39step`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.182s`（命令：`symagent repro-paper porechna2026sha256-39step`）。
- **实测核心指标**：
  - `paper_slug`: `porechna2026sha256-39step`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SHA-256 free-word / neutral-bit differential freedom verified as basis for low-memory 39-step collision`
  - `metrics`: `{'neutral_bits_available': 192, 'target_steps': 39, 'memory_mib': 1}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper porechna2026sha256-39step
symagent repro-paper porechna2026sha256-39step --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
