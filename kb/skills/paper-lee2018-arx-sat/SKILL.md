---
name: paper-lee2018-arx-sat
description: "Paper reproduction playbook for HoChang Lee, Seojin Kim, HyungChul Kang, Deukjo Hong, Jaechul Sung, Seokhie Hong (2018, lee2018sat) - Calculating the Approximate Probability of Differentials for ARX-Based Cipher Using SAT Solver"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SPECK, 1.1-A, lee2018sat]
---

# 论文复现指南：Calculating the Approximate Probability of Differentials for ARX-Based Cipher Using SAT Solver（2018）

## 1. 论文信息与边界声明
- **论文**：HoChang Lee, Seojin Kim, HyungChul Kang, Deukjo Hong, Jaechul Sung, Seokhie Hong, *"Calculating the Approximate Probability of Differentials for ARX-Based Cipher Using SAT Solver"*（JKIISC 28(1)，2018，库内 slug `lee2018sat`，链接 `https://doi.org/10.13089/JKIISC.2018.28.1.15`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`speck`。
- **严格边界**：精确验证 32-bit Lipmaa–Moriai 模加差分权重公式（MSB=0、1-bit LSB=1、2-bit LSB=2）作为 ARX SAT 编码基元。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：본 논문에서는 SAT 솔버를 이용하여 디퍼렌셜 확률의 근사값을 구하는 방법에 대해서 설명한다. SAT 솔버를 이용해서 이미 알려진 차분특성을 디퍼렌셜로 구성하여 확률을 높일 수 있다. 본 논문에서 제안하는 방법으로 SPECK32와 SPECK48의 디퍼렌셜을 구성하였다. SPECK32는 2^-30.39의 확률을 가지는 10-라운드 디퍼렌셜을 찾아냈고, SPECK48은 2^-46.8의 확률을 가지는 12-라운드 디퍼렌셜을 찾아냈다. 두 특성 모두 가장 길고 높은 확률을 가지는 새로운 디퍼렌셜이다. 본 논문에서 발견한 디퍼렌셜을 이용해서 SPECK32/64의 15 라운드 차분공격, SPECK48/72의 16 라운드 차분공격, SPECK48/96의 17 라운드 차분공격을 하여 이전 공격보다 각각 1 라운드 씩 개선하였다.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper lee2018sat`，实测耗时 `0.0s`）：
  - `weight_msb_cancel`: `-0.0`
  - `weight_1bit_lsb`: `1.0`
  - `weight_2bit_lsb`: `2.0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper lee2018sat
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
