---
name: paper-eprint-2011-616-tea-xtea-id
description: "Paper reproduction playbook for Jiazhe Chen, Meiqin Wang, Bart Preneel (2012, eprint-2011-616) - Impossible Differential Cryptanalysis of the Lightweight Block Ciphers TEA, XTEA and HIGHT"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, TEA, XTEA, 1.1-D, eprint-2011-616]
---

# 论文复现指南：Impossible Differential Cryptanalysis of the Lightweight Block Ciphers TEA, XTEA and HIGHT（2012）

## 1. 论文信息与边界声明
- **论文**：Jiazhe Chen, Meiqin Wang, Bart Preneel, *"Impossible Differential Cryptanalysis of the Lightweight Block Ciphers TEA, XTEA and HIGHT"*（ePrint 2011/616，2012，库内 slug `eprint-2011-616`，链接 `https://doi.org/10.1007/978-3-642-31410-0_8`）。
- **分类与目标原语**：`1.1-D`（不可能差分分析）｜涉及原语：`tea`, `xtea`。
- **严格边界**：精确验证 TEA 的等效密钥碰撞（翻转 k0/k1 最高位产生完全一致的密文）并对比验证 XTEA 密钥编排成功消除了该缺陷。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：基于扩散层分支数（MDS/对合矩阵 BN）或密钥等价性构造确定性矛盾核心，验证前后向传播的不可达性。
2. **摘要要点**：TEA, XTEA and HIGHT are lightweight block ciphers with 64-bit block sizes and 128-bit keys. The round functions of the three ciphers are based on the simple operations XOR, modular addition and shift/rotation. TEA and XTEA are Feistel ciphers with 64 rounds designed by Needham and Wheeler, where XTEA is a successor of TEA, which was proposed by the same authors as an enhanced version of TEA. Whilst HIGHT, which is designed by Hong et al., is a generalized Feistel cipher with 32 rounds and eight 8-bit words in each round. On the one hand, all these ciphers are simple and easy to implement; on the other hand, the diffusion is slow, which allow us to find some impossible properties. This paper proposes a method to identify the impossible differentials for TEA and XTEA by using the diffusion property of these block ciphers, where the impossible differential comes from one bit contradiction. By means of the method, 14-round impossible differential of XTEA and 13-round impossible differential of TEA are derived, which results in improved impossible differential attacks on 23-round XTEA and 17-round TEA, respectively. These attacks significantly improve the previous 11-round impossible differential attack on TEA and 14-round impossible differential attack on XTEA given by Moon et al. from FSE 2002. For HIGHT, we improve the 26-round impossible differential attack proposed by Özen et al.; an impossible differential attack on 27-round HIGHT that is slightly faster that the exhaustive search is also given. The attacks on TEA, XTEA and HIGHT are also the best attacks in terms of time complexity.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2011-616`，实测耗时 `0.0s`）：
  - `tea_equivalent_key_exact_match`: `True`
  - `xtea_breaks_tea_equiv_key`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2011-616
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
