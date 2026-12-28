---
name: paper-github-wrtheta-present-neural
description: "Paper reproduction playbook for WrTheta (2026, github-wrtheta-present-neural-differential-cryptanalysis) - WrTheta/present-neural-differential-cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, tool-github, github-wrtheta-present-neural-differential-cryptanalysis]
---

# 论文复现指南：WrTheta/present-neural-differential-cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：WrTheta, *"WrTheta/present-neural-differential-cryptanalysis"*（GitHub，2026；分类 `tool-github`；库内 slug `github-wrtheta-present-neural-differential-cryptanalysis`）。
- **原始链接**：https://github.com/WrTheta/present-neural-differential-cryptanalysis
- **研究领域与目标原语**：开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）｜关联算法：`present`。
- **严格边界**：在 3 轮 PRESENT 上运行 fresh-key 区分器基准（准确率 >85% 且 7 轮负对照零显著性）；不含深度神经网络训练。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `开源密码分析工具与参考实现（Open-Source Cryptanalysis Tooling）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：This repository implements the proposed Neural Differential Cryptanalysis framework on the lightweight block cipher PRESENT.
- **知识库审校注记**：stars=0; updated=2026-08-23; license=MIT; GitHub 检索候选，需检查许可证与可用性。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_498_github_present_neural`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.279s`（命令：`symagent repro-paper github-wrtheta-present-neural-differential-cryptanalysis`）。
- **实测核心指标**：
  - `present_3r_neural_baseline_acc`: `0.984`
  - `neg_control_z`: `0.09`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **本地等价复现与许可证核查**：在不依赖外网克隆第三方仓库的前提下，通过 SymAgent 内置求解器与参考算法等价复核工具核心原语，并留存可复现的确定性断言结果。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper github-wrtheta-present-neural-differential-cryptanalysis
symagent repro-paper github-wrtheta-present-neural-differential-cryptanalysis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
