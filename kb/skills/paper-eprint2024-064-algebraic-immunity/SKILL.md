---
name: paper-eprint2024-064-algebraic-immunity
description: Paper reproduction playbook for Extreme Algebraic Attacks (ePrint 2024/064) - exact Algebraic Immunity (AI) and annihilator audit across all 255 nonzero AES S-box components.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, algebraic-immunity, annihilator, AES, S-box, eprint-2024-064]
---

# 论文复现指南：极端代数攻击与代数免疫度审计（ePrint 2024/064）

## 1. 论文信息与边界声明
- **论文**：*"Extreme Algebraic Attacks"*（ePrint `2024/064`，库内 slug `eprint-2024-064`）。
- **复现范围**：基于零化子（annihilator）线性代数判定方法，精确计算 AES 8-bit S 盒全部 8 个输出坐标函数以及全部 255 个非零线性组合分量函数的代数免疫度（Algebraic Immunity, AI）。
- **严格边界**：本复现是对 AES S 盒组件代数免疫度的精确结构审计（验证所有分量均达到最优理论下界 `AI = 4`、不存在次数 $\le 3$ 的零化子），属于**防御性/负结果结构审计**，不构成对完整 AES 或现有流密码的实用破解。

## 2. 论文核心思想
1. **零化子与代数免疫度（AI）**：对布尔函数 $f : \mathbb{F}_2^n \to \mathbb{F}_2$，若存在非零低次函数 $g$ 使得 $f \cdot g = 0$ 或 $(1 \oplus f) \cdot g = 0$，则可在代数攻击中用更低次方程替代 $f$。函数 $f$ 的代数免疫度 $\mathrm{AI}(f)$ 定义为 $f$ 或 $1 \oplus f$ 最小非零零化子的代数次数，理论最大值为 $\lceil n/2 \rceil$（8-bit 时为 4）。
2. **极端代数免疫度（EAI）**：ePrint 2024/064 将 Courtois–Meier 代数攻击推广到状态更新后过滤的场景，提出 EAI 概念并分析其上下界，强调不仅单个坐标函数，整个向量布尔函数的所有非零线性组合都必须抵抗低次零化子。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_reproductions.py::repro_eprint2024_064_ai`
- **实测结果**：
  - 对 AES S 盒 8 个输出坐标与全部 255 个非零线性组合在 $\mathrm{GF}(2)$ 上求解次数 $d = 1, 2, 3, 4$ 的零化子线性方程组（总耗时 0.245s）；
  - 8 个坐标函数 `coordinate_ai_degrees = [4, 4, 4, 4, 4, 4, 4, 4]`；
  - 全部 255 个非零组合 `ai_histogram_nonzero_combinations = {"4": 255}`，`degree_le3_annihilator_exists = False`（`verified = True`）。

## 4. 复现关键要点与易错陷阱
- **必须同时检查 $f$ 与 $1 \oplus f$ 两侧零化子**：漏检其中一侧会高估函数的真实代数免疫度。
- **必须检查全部 $2^m - 1$ 个分量组合**：只检查 8 个标准坐标函数可能会漏掉某个线性组合存在低次零化子的隐患。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-064
```
- 实现：`src/symagent/analysis/paper_reproductions.py`、`src/symagent/analysis/aes_algebraic_immunity.py`
