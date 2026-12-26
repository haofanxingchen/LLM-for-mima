---
name: method-evolutionary-distinguisher
description: "AlphaEvolve / EvoCrypto-inspired evolutionary differential-linear distinguisher discovery over ARX and SPN ciphers with a mandatory disjoint fresh-key held-out verification gate."
roles: lead, experimenter
tags: [AlphaEvolve, EvoCrypto, evolutionary, differential-linear, distinguisher, SPECK, SipHash, PRESENT, verification]
---

# 方法指南：AlphaEvolve / EvoCrypto 风格进化区分器发现与留出验证门

## 1. 核心流程
- 针对缩减轮 `speck32`、`siphash`、`present`、`gift`、`skinny`、`midori`、`led`、`prince`、`rectangle`，在无预设差分或掩码的情况下自动运行种群进化（单比特翻转、ARX 旋转变异、交叉重组与单遍输出比特掩码筛选）。
- 强制隔离 **发现集** 与 **留出验证集**（全新随机种子 + 全新随机密钥），仅当留出集双侧检验 $z \ge 5.0$ 且偏差符号与发现集一致时才判定 `verified=True`。

## 2. 平台调用入口
- CLI：`symagent evolve-distinguisher speck32 --rounds 3 --json`
- Agent 工具：`run_advanced_primitive(primitive="evolve_distinguisher", cipher="speck32", params={"rounds": 3})`
- 源码：[evolve_distinguisher.py](file:///d:/毕设相关/symagent/src/symagent/analysis/evolve_distinguisher.py)
