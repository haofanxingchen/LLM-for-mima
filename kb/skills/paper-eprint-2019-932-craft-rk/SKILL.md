---
name: paper-eprint-2019-932-craft-rk
description: "Paper reproduction playbook for Muhammad ElSheikh, Amr M. Youssef (2019, eprint-2019-932) - Related-key Differential Cryptanalysis of Full Round CRAFT"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CRAFT, 1.1-A, eprint-2019-932]
---

# 论文复现指南：Related-key Differential Cryptanalysis of Full Round CRAFT（2019）

## 1. 论文信息与边界声明
- **论文**：Muhammad ElSheikh, Amr M. Youssef, *"Related-key Differential Cryptanalysis of Full Round CRAFT"*（ePrint 2019/932，2019，库内 slug `eprint-2019-932`，链接 `https://eprint.iacr.org/2019/932`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`craft`。
- **严格边界**：精确验证 CRAFT 4-bit S 盒的对合性（S(S(x))=x）与 DU=4；非完整 32 轮相关密钥攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：$\texttt{CRAFT}$ is a lightweight tweakable block cipher introduced in FSE 2019. One of the main design criteria of $\texttt{CRAFT}$ is the efficient protection of its implementations against differential fault analysis. While the authors of $\texttt{CRAFT}$ provide several cryptanalysis results in several attack models, they do not claim any security of $\texttt{CRAFT}$ against related-key differential attacks. In this paper, we utilize the simple key schedule of $\texttt{CRAFT}$ to propose a systematic method for constructing several repeatable 2-round related-key differential characteristics with probability $2^{-2}$. We then employ one of these characteristics to mount a key recovery attack on full-round $\texttt{CRAFT}$ using $2^{31}$ queries to the encryption oracle and $2^{85}$ encryptions, and $2^{41}$ 64-bit blocks of memory. Additionally, we manage to use 8 related-key differential distinguishers, with 8 related-key differences, in order to mount a key recovery attack on the full-round cipher with $2^{35.17}$ queries to the encryption oracle, $2^{32}$ encryptions and about $2^6$ 64-bit blocks of memory. Furthermore, we present another attack that recovers the whole master key with $2^{36.09}$ queries to the encryption oracle and only $11$ encryptions with $2^7$ blocks of memory using 16 related-key differential distinguishers.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2019-932`，实测耗时 `0.002s`）：
  - `craft_sbox_involution`: `True`
  - `craft_sbox_du`: `4`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2019-932
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
