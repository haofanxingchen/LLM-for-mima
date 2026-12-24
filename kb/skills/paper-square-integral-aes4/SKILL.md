---
name: paper-square-integral-aes4
description: Paper reproduction playbook for Daemen-Knudsen-Rijmen (FSE 1997, daemen1997square) 3-round AES integral distinguisher and 4-round AES-128 Square key recovery.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, run_experiment, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, Square, integral, key-recovery, daemen1997square]
---

# 论文复现指南：AES-128 3 轮积分区分器与 4 轮 Square 密钥恢复

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Lars R. Knudsen, Vincent Rijmen, *"The Block Cipher Square"*（FSE 1997，`daemen1997square`），以及后续应用到 Rijndael/AES 的经典 Square/Integral 攻击框架。
- **目标对象**：reduced-round AES-128/192/256（3 完整轮积分区分器；4 轮 AES-128 端到端主密钥恢复）。
- **严格边界**：仅覆盖 **3–4 / 10 轮**，属经典教学与平台端到端复现基线；5 轮及以上独立轮密钥下经典积分区分器已由文献证明不存在，**不是**完整 AES 破解。

## 2. 论文核心思想
1. **Λ-set（饱和集合）构造**：固定 15 个输入字节为常量，令 1 个活跃字节遍历全部 256 个取值 `0x00..0xff`，构成包含 256 个选择明文的 Λ-set。
2. **3 完整轮平衡性传播**：
   - 第 1 轮后：活跃字节扩散为 1 列（4 个活跃字节）；
   - 第 2 轮后：ShiftRows + MixColumns 使全部 16 个字节均为活跃（各自遍历 `0..255`）；
   - 第 3 轮后：SubBytes 保持全排列，ShiftRows 重排位置，MixColumns 线性组合后全部 16 个字节满足**平衡性（Balance）**：256 个状态的逐字节 XOR 和恒为 `0`。
3. **第 4 轮逐字节密钥猜测与交集过滤**：标准 4 轮末轮无 MixColumns（仅 SubBytes → ShiftRows → AddRoundKey），因此可对末轮 16 个子密钥字节**彼此独立**地逐字节穷举 `0..255`：逆向 `InvSubBytes(c_i ⊕ k_i)` 并检验 256 个密文的 XOR 和是否为 0。单组 Λ-set 的误报率约 `1/256`，使用 `sets=3` 组独立 Λ-set 取交集即可唯一锁定末轮密钥 `K4`。
4. **反向密钥编排恢复主密钥**：AES-128 密钥编排完全可逆，从恢复的 `K4` 反向递推 4 轮即可还原 16 字节主密钥 `K0`。

## 3. 平台复现思路
- **核心模块**：`src/symagent/analysis/aes_integral.py`
  1. 纯 Python reduced-round AES-128/192/256 实现，先与 FIPS-197 附录 C.1/C.2/C.3 官方测试向量校验。
  2. `mode="distinguish"`（3 完整轮）：验证单个 Λ-set 经 3 完整轮后 16/16 输出字节 XOR 和为 0。
  3. `mode="attack"`（4 轮）：生成 `sets` 组独立 Λ-set（默认 `sets=3`，数据 `256 * sets` 选择明文），逐字节独立过滤末轮密钥候选并反向密钥编排恢复主密钥。
  4. **独立复核与契约**：用恢复出的主密钥对随机明文重加密检验，并绑定 `integral-key-recovery` 声明契约强制记录 4/10 轮边界。

## 4. 复现关键要点与易错陷阱
- **1–3 轮带末轮约定时的退化现象**：1–3 轮如果省略末轮 MixColumns，单字节平衡检验会出现大量错误密钥也满足 XOR=0 的退化情况，不可当作有效密钥恢复。
- **独立集合数量 `sets`**：`sets=1` 平均留下 ~2 个候选字节，`sets=2` 仍有极小概率碰撞，默认 `sets=3`（768 个选择明文）可在毫秒/秒级稳定唯一恢复。
- **反向密钥编排 Rcon 索引**：反推 `K4 → K3 → K2 → K1 → K0` 时必须使用对应轮次 `r=4,3,2,1` 的 Rcon 常量且先解 `w[3], w[2], w[1]` 再解 `w[0]`。

## 5. 复现命令与关联文件
```powershell
symagent aes-attack --mode distinguish --rounds 3
symagent aes-attack --mode attack --rounds 4 --sets 3 --record
symagent experiment-reproduce 124
```
- 实现：`src/symagent/analysis/aes_integral.py`
- 测试：`tests/test_aes_integral.py`
- 文档：`docs/aes-cryptanalysis.md`、`kb/literature/aes-square.yaml`
