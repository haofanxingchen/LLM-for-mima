---
name: paper-eprint-2009-111-md5-cpc
description: "Paper reproduction playbook for Marc Stevens, Alexander Sotirov, Jacob Appelbaum, Arjen Lenstra, David Molnar, Dag Arne Osvik, Benne de Weger (2009, eprint-2009-111) - Short Chosen-Prefix Collisions for MD5 and the Creation of a Rogue CA Certificate"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, MD5, 1.2-I, eprint-2009-111]
---

# 论文复现指南：Short Chosen-Prefix Collisions for MD5 and the Creation of a Rogue CA Certificate（2009）

## 1. 论文信息与边界声明
- **论文**：Marc Stevens, Alexander Sotirov, Jacob Appelbaum, Arjen Lenstra, David Molnar, Dag Arne Osvik, Benne de Weger, *"Short Chosen-Prefix Collisions for MD5 and the Creation of a Rogue CA Certificate"*（ePrint 2009/111，2009，库内 slug `eprint-2009-111`，链接 `https://eprint.iacr.org/2009/111`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`md5`。
- **严格边界**：精确核验 32-bit 模加 MSB（权重 0）与 LSB（权重 1）差分权重基元；不含实际证书碰撞生成。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：We present a refined chosen-prefix collision construction for MD5 that allowed creation of a rogue Certification Authority (CA) certificate, based on a collision with a regular end-user website certificate provided by a commercial CA. Compared to the previous construction from Eurocrypt 2007, this paper describes a more °exible family of differential paths and a new variable birthdaying search space. Combined with a time-memory trade-off, these improvements lead to just three pairs of near-collision blocks to generate the collision, enabling construction of RSA moduli that are sufficiently short to be accepted by current CAs. The entire construction is fast enough to allow for adequate prediction of certificate serial number and validity period: it can be made to require about 2^{49} MD5 compression function calls. Finally, we improve the complexity of identical-prefix collisions for MD5 to about 2^{16} MD5 compression function calls and use it to derive a practical single-block chosen-prefix collision construction of which an example is given.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2009-111`，实测耗时 `0.0s`）：
  - `md5_msb_weight`: `-0.0`
  - `md5_lsb_weight`: `1.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2009-111
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`
