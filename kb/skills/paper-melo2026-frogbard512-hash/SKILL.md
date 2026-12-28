---
name: paper-melo2026-frogbard512-hash
description: "Paper reproduction playbook for Victor Duarte Melo (2026, arxiv-2606-21779) - FrogBard-512: Design and Experimental Evaluation of a Four-Voice Permutation-Based Hash Function"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.2-H, arxiv-2606-21779]
---

# 论文复现指南：FrogBard-512: Design and Experimental Evaluation of a Four-Voice Permutation-Based Hash Function（2026）

## 1. 论文信息与边界声明
- **论文**：Victor Duarte Melo, *"FrogBard-512: Design and Experimental Evaluation of a Four-Voice Permutation-Based Hash Function"*（arXiv，2026；分类 `1.2-H`；库内 slug `arxiv-2606-21779`）。
- **原始链接**：http://arxiv.org/abs/2606.21779v1
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`aes`。
- **严格边界**：核验 FrogBard-512 四声部 AES 仿射等价 S 盒全部严格保持 DU=4 仿射不变量；不含完整 2048-bit 16 轮 AVX2 吞吐量基准。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：FrogBard-512 is an experimental 512-bit hash function based on a custom 2048-bit permutation organized as four 512-bit voices. The sequential mode uses a 1024-bit rate, a 1024-bit capacity, 128-byte message blocks, and a 16-round permutation. Each round combines public round constants, four AES-derived affine-equivalent byte substitutions, ARX quarter-rounds, a parity-dependent cross-voice mixing layer, and fixed lane permutations. The design also includes a separately domain-separated tree mode with 1 MiB leaves, multithreaded processing, and an AVX2 backend for four independent equal-length messages. This paper gives a self-contained description of the construction, constant generation, padding, finalization, tree encoding, implementation profiles, and conformance vectors. It also reports an experimental evaluation covering fixed-vector tests, streaming equivalence, permutation inversion, scalar and SIMD agreement, sanitizer runs, Valgrind-based memory and race analysis, randomized API testing, libFuzzer, AFL++, reduced-round diffusion measurements, and large-stream statistical testing with PractRand and Dieharder. The reported results provide evidence of implementation consistency and the absence of obvious statistical defects in the tested configurations. They do not establish collision resistance, preimage resistance, indifferentiability, or structural security. FrogBard-512 remains a research prototype and has not undergone independent cryptanalysis.
- **知识库审校注记**：arXiv API 自动检索条目；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_392_melo2026_frogbard512`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.044s`（命令：`symagent repro-paper arxiv-2606-21779`）。
- **实测核心指标**：
  - `four_voice_sbox_dus`: `[4, 4, 4, 4]`
  - `all_du_4`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2606-21779
symagent repro-paper arxiv-2606-21779 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
