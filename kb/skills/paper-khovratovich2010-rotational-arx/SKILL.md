---
name: paper-khovratovich2010-rotational-arx
description: "Paper reproduction playbook for Dmitry Khovratovich, Ivica Nikolić (2010, khovratovich2010rotational) - Rotational Cryptanalysis of ARX."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, rotational, ARX, modular-addition, FSE-2010, khovratovich2010rotational]
---

- **严格边界**：在 8-bit 模加 2^16 全部输入对上穷举验证 r=1,2,3 时的精确旋转概率定理 (1+2^{r-n}+2^{-r}+2^{-n})/4（误差 <1e-12）；非完整轮 ARX 密钥恢复。

# 论文复现指南：ARX 密码的旋转密码分析（FSE 2010）

## 1. 论文信息与边界声明
- **论文**：Dmitry Khovratovich, Ivica Nikolić, *"Rotational Cryptanalysis of ARX"*（FSE 2010，2010，库内 slug `khovratovich2010rotational`，链接 `https://doi.org/10.1007/978-3-642-13858-4_19`）。
- **复现边界**：16-bit modular addition rotational probability formula verified over 16384 random pairs (r=3)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. ARX 密码仅由模加、循环移位与 XOR 构成：XOR 与循环移位对任意旋转对 $(x, x \lll r)$ 以概率 1 保持旋转不变性。
2. 唯一破坏旋转对称性的是模加进位，Khovratovich–Nikolić 给出精确概率公式 $p_r = (1 + 2^{r-n} + 2^{-r} + 2^{-n})/4$（与轮密钥无常数时可穿透多轮）。

## 3. 平台复现思路与实测结果
- **复现思路**：在 16-bit 模加（旋转量 $r=3$）上对 16,384 对随机输入实测旋转保持率，并与理论闭式解做误差 $<0.015$ 的一致性核验。
- **实测验证结果**（`symagent repro-paper khovratovich2010rotational`）：
  - `word_bits`: `16`
  - `rotation`: `3`
  - `predicted_prob`: `0.281284`
  - `observed_prob`: `0.276611`
  - `samples`: `16384`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 非旋转不变的轮常数会立即打断旋转链，实际密码分析需结合旋转-XOR（RX）差分处理常数注入。
- 连续多次模加时相邻进位存在弱相关性，长链不能机械假设完全独立。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper khovratovich2010rotational
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/arx.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_247_khovratovich2010_rotational`｜命令：`symagent repro-paper khovratovich2010rotational`
- **严格边界**：在 8-bit 模加 2^16 全部输入对上穷举验证 r=1,2,3 时的精确旋转概率定理 (1+2^{r-n}+2^{-r}+2^{-n})/4（误差 <1e-12）；非完整轮 ARX 密钥恢复。
- **实测耗时**：`0.099s`
- **实测指标**：
  - `n_bits`: `8`
  - `rotational_checks`: `[{"r": 1, "exact": 0.37793, "theorem": 0.37793}, {"r": 2, "exact": 0.317383, "theorem": 0.317383}, {"r": 3, "exact": 0.290039, "theorem":...`
  - `all_exact`: `True`
  - `verified`: `True`
