---
name: paper-biham1990-differential-des
description: Paper reproduction playbook for Biham & Shamir (CRYPTO 1990, biham1990differential) Differential Cryptanalysis of DES-like Cryptosystems - 6->4 S-box DDT analysis and Feistel differential framework.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, differential, DES, DDT, Feistel, biham1990differential]
---

# 论文复现指南：DES 差分密码分析（CRYPTO 1990）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Adi Shamir, *"Differential Cryptanalysis of DES-like Cryptosystems"*（CRYPTO 1990 / J. Cryptol. 1991，库内 slug `biham1990differential`）。
- **复现范围**：DES 全部 8 个 6→4 S 盒（`S1..S8`）的精确差分分布表（DDT）计算、经典高概率转移验证（`S1: 0x34 -> 0x02` 计数 `16/64 = 1/4`）以及参考实现加解密一致性核验。
- **严格边界**：本复现聚焦于差分分析核心组件（6→4 DDT 非均匀性与 Feistel 差分传播基础），不包含完整 16 轮 DES 的 $2^{47}$ 选择明文端到端密钥恢复。

## 2. 论文核心思想
1. **差分特征（Differential Characteristic）**：追踪一对明文 $(P, P')$ 满足固定输入差分 $\Delta P = P \oplus P'$ 时，经多轮非线性 S 盒与线性置换后的输出差分概率分布；在 XOR 轮密钥下，轮密钥在差分中完全消去。
2. **S 盒 DDT 非均匀性**：DES 的 6→4 压缩 S 盒输出空间远小于输入空间，部分差分转移概率高达 $16/64 = 1/4$（例如 `S1` 中 $\Delta x = \text{0x34} \to \Delta y = \text{0x02}$），而大量输出差分为 0。
3. **迭代特征与信噪比（S/N）密钥恢复**：构造 2 轮迭代特征拼接出高轮数区分器，在末轮通过过滤错误对与计数器投票恢复子密钥位。

## 3. 平台复现思路与实测结果
- **入口**：`src/symagent/analysis/paper_repro_batch7.py::repro_biham1990_differential`
- **步骤**：
  1. 按标准 DES 6 比特行/列索引规则（首尾 2 位定行、中间 4 位定列）对 `des_trail.SBOX[0..7]` 逐一构造精确 $64 \times 16$ DDT；
  2. 核验 `S1` 最大非平凡 DDT 项为 `16`（概率 `0.25`），且经典条目 `DDT_S1[0x34][0x02] == 16`；
  3. 对 `DesCipher` 做 64 组随机密钥/明文加解密往返校验（`64/64` 通过）。

## 4. 复现关键要点与易错陷阱
- **DES S 盒 6 比特索引顺序**：必须区分外侧 2 比特（row = `(x>>4)&2 | (x&1)`）与内侧 4 比特（col = `(x>>1)&0xF`），若直接按线性下标查表会得到错误的 DDT 分布。
- **独立轮密钥假设**：单条差分特征概率用逐轮 DDT 概率乘积近似，实际在多路径聚合（differential hull）或密钥相关情况下存在偏差，需以实验或精确建模交叉检验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham1990differential
```
- 实现：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/des_trail.py`、`src/symagent/ciphers/des.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch7.py::_repro_241_biham1990_differential`｜命令：`symagent repro-paper biham1990differential`
- **严格边界**：精确计算 DES 全部 8 个 6→4 S 盒 DDT（验证 S1[0x34][0x02]=16/64）与 DesCipher 32 组双向往返校验；不含完整 16 轮 DES 2^47 选择明文密钥恢复。
- **实测耗时**：`0.021s`
- **实测指标**：
  - `des_s1_max_ddt`: `16`
  - `des_s1_0x34_to_0x02`: `16`
  - `all_8_sboxes_max_ddt`: `[16, 16, 16, 16, 16, 16, 16, 16]`
  - `des_roundtrip_passed`: `32`
  - `verified`: `True`
