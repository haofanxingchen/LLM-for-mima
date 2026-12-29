---
name: paper-hu2021-nested-monomial-grain
description: "Paper reproduction playbook for Kai Hu, Siwei Sun, Yosuke Todo, Meiqin Wang, Qingju Wang (2021, eprint-2021-1225) - Massive Superpoly Recovery with Nested Monomial Predictions"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128AEAD, PRESENT, 1.1-F, eprint-2021-1225]
---

# 论文复现指南：Massive Superpoly Recovery with Nested Monomial Predictions（2021）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Siwei Sun, Yosuke Todo, Meiqin Wang, Qingju Wang, *"Massive Superpoly Recovery with Nested Monomial Predictions"*（ePrint 2021/1225，2021；分类 `1.1-F`；库内 slug `eprint-2021-1225`）。
- **原始链接**：https://eprint.iacr.org/2021/1225
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`grain-128aead, present`。
- **知识库关联攻击基准**：Grain-128AEAD cube (191/384r)。
- **严格边界**：联合核验 Grain-128AEAD 密钥流、48 轮立方检验与 SPN 单项式预测框架；不含 191 轮 Grain-128AEAD 完整嵌套超多项式恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `grain-128aead, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Determining the exact algebraic structure or some partial information of the superpoly for a given cube is a necessary step in the cube attack -- a generic cryptanalytic technique for symmetric-key primitives with some secret and public tweakable inputs. Currently, the division property based approach is the most powerful tool for exact superpoly recovery. However, as the algebraic normal form (ANF) of the targeted output bit gets increasingly complicated as the number of rounds grows, existing methods for superpoly recovery quickly hit their bottlenecks. For example, previous method stuck at round 842, 190, and 892 for Trivium, Grain-128AEAD, and Kreyvium, respectively. In this paper, we propose a new framework for recovering the exact ANFs of massive superpolies based on the monomial prediction technique (ASIACRYPT 2020, an alternative language for the division property). In this framework, the targeted output bit is first expressed as a polynomial of the bits of some intermediate states. For each term appearing in the polynomial, the monomial prediction technique is applied to determine its superpoly if the corresponding MILP model can be solved within a preset time limit. Terms unresolved within the time limit are further expanded as polynomials of the bits of some deeper intermediate states with symbolic computation, whose terms are again processed with monomial predictions. The above procedure is iterated until all terms are resolved. Finally, all the sub-superpolies are collected and assembled into the superpoly of the targeted bit. We apply the new framework to Trivium, Grain-128AEAD, and Kreyvium. As a result, the exact ANFs of the superpolies for 843-, 844- and 845-round Trivium, 191-round Grain-128AEAD and 894-round Kreyvium are recovered. Moreover, with help of the Möbius transform, we present a novel key-recovery technique based on superpolies involving all key bits by exploiting the sparse structures, which leads to the best key-recovery attacks on the targets considered.
- **知识库审校注记**：已核验元数据与技术摘要（ePrint 2021/1225, 2021），并在平台完成可运行复现。
- **关键攻击指标（Grain-128AEAD）**：类型 `cube`，攻击/区分轮数 `191/384`，时间 $2^{118.6}$，数据 $2^{116.26}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_331_hu2021_nested_monomial`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.023s`（命令：`symagent repro-paper eprint-2021-1225`）。
- **实测核心指标**：
  - `grain128aead_ct_len`: `24`
  - `monomial_transitions_count`: `90`
  - `grain128aead_48r_cube_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Grain-128AEAD 密钥流/MAC 交织抽取**：初始化后偶数位用于加密、奇数位输入认证累加器，封装密文长度含 8 字节认证标签，测试时切勿与纯密钥流长度混淆。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2021-1225
symagent repro-paper eprint-2021-1225 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
