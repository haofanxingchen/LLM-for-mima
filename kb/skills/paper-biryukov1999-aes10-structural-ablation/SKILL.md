---
name: paper-biryukov1999-aes10-structural-ablation
description: Full 10-round AES-128 structural ablation suite (Linear S-box, No MixColumns, No ShiftRows, Identical Round Keys / Biryukov-Wagner Slide Attack FSE 1999) proving which exact component blocks low-complexity 10-round black-box attacks.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, 10-round, ablation, slide-attack, FSE-1999, wide-trail]
---

# 论文与实验复现指南：完整 10 轮 AES-128 四维结构消融实验（含 Slide Attack FSE 1999）

## 1. 研究目的与边界声明
- **核心问题**：为什么标准 10 轮 AES-128 能抵御全部低复杂度纯黑盒攻击？拆掉哪一个设计组件后，完整 10 轮 AES-128 会在毫秒内被纯黑盒攻破？
- **关联论文**：Alex Biryukov, David Wagner, *"Slide Attacks"*（FSE 1999）与 Joan Daemen, Vincent Rijmen, *The Design of Rijndael*。
- **复现范围**：保持其余三项设计不变，逐一消融 ① S-box 非线性、② MixColumns 扩散、③ ShiftRows 跨列置换、④ 密钥扩展轮差异（Rcon），对每个完整 10 轮消融变体执行 100% 纯黑盒攻击，并与标准 10 轮 AES-128 对照。

## 2. 四项结构消融原理与实测结果
- **实现模块**：`src/symagent/analysis/aes_10r_ablation.py`（CLI `symagent aes-ablation`）
- **实测结果（总耗时 0.12 秒）**：
  1. **去掉 S-box 非线性（仅保留仿射层）**：完整 10 轮坍缩为仿射映射，仅需 **129 选择明文** 黑盒高斯恢复，随机新密文预测 **`32/32`（100%）**（标准 AES 为 `0/32`）；
  2. **去掉 MixColumns**：16 字节退化为 16 个独立 8-bit 置换，**273 选择明文** 恢复完整 10 轮码本，预测 **`32/32`（100%）**（标准 AES 单字节翻转影响 16 字节）；
  3. **去掉 ShiftRows**：4 列彻底隔离，跨列字节翻转 **`0/64`**（标准 AES `64/64`），且 CP-SAT 形式化证毕 10 轮最小活跃 S-box 从 **`OPTIMAL=55`** 骤降至 **`OPTIMAL=25`**；
  4. **去掉轮密钥差异（$K_0=\dots=K_{10}$，Slide Attack）**：完整 10 轮呈现 **`64/64`（100%）** 与轮数无关的滑动不变性（标准 AES `0/64`）。

## 3. 复现命令与关联文件
```powershell
symagent aes-ablation --seed 42
pytest tests/test_aes_ablation_and_rk.py -k ablation
```
- 实现：`src/symagent/analysis/aes_10r_ablation.py`
- 测试：`tests/test_aes_ablation_and_rk.py`
