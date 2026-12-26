---
name: paper-eprint-2017-160-ascon-cube
description: "Paper reproduction playbook for Zheng Li, Xiaoyang Dong, Xiaoyun Wang (2017, eprint-2017-160) - Conditional Cube Attack on Round-Reduced ASCON"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ASCON, 1.1-E, eprint-2017-160]
---

# 论文复现指南：Conditional Cube Attack on Round-Reduced ASCON（2017）

## 1. 论文信息与边界声明
- **论文**：Zheng Li, Xiaoyang Dong, Xiaoyun Wang, *"Conditional Cube Attack on Round-Reduced ASCON"*（ePrint 2017/160，2017，库内 slug `eprint-2017-160`，链接 `https://eprint.iacr.org/2017/160`）。
- **分类与目标原语**：`1.1-E`（积分、立方与可分性分析）｜涉及原语：`ascon`。
- **严格边界**：核验 Ascon-128 AEAD 双向加解密并对比 1 轮与 3 轮单比特差分扩散增速；非 6/7 轮完整条件立方攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：利用非线性层低代数次数（如二次 chi/Ascon S 盒）构造降轮立方零和区分器，验证全状态位零和性质。
2. **摘要要点**：This paper evaluates the secure level of authenticated encryption Ascon against cube-like method. Ascon submitted by Dobraunig et al. is one of 16 survivors of the 3rd round CAESAR competition. The cube-like method is first used by Dinur et al. to analyze Keccak keyed modes. At CT-RSA 2015, Dobraunig et al. applied this method to 5/6-round reduced Ascon, whose structure is similar to Keccak keyed modes. However, for Ascon the non-linear layer is more complex and state is much smaller, which make it hard for the attackers to select enough cube variables that do not multiply with each other after the first round. This seems to be the reason why the best previous key-recovery attack is on 6-round Ascon, while for Keccak keyed modes (Keccak-MAC and Keyak) the attacked round is no less than 7-round. In this paper, we generalize the conditional cube attack proposed by Huang et al., and find new cubes depending on some key bit conditions for 5/6-round reduced Ascon, and translate the previous theoretic 6-round attack with 266 time complexity to a practical one with 240 time complexity. Moreover, we propose the first 7-round key-recovery attack on Ascon. By introducing the cube-like key-subset technique, we divide the full key space into many subsets according to different key conditions. For each key subset, we launch the cube tester to determine if the key falls into it. Finally, we recover the full key space by testing all the key subsets. The total time complexity is about 2103.9

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2017-160`，实测耗时 `0.0s`）：
  - `ascon128_aead_roundtrip_ok`: `True`
  - `ascon_1r_hw`: `9`
  - `ascon_3r_hw`: `143`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2017-160
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
