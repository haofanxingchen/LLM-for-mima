---
name: paper-demirci2008-derbez2013-aes-ds-mitm
description: Demirci-Selcuk Meet-in-the-Middle (DS-MITM) cryptanalysis of AES: real 128-bit AES-128 3-full-round 9-byte parameterization theorem and 100% black-box 4-round SR(4,4,4,4) full master-key recovery from ONLY 16 chosen plaintexts.
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, aes_attack, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, black-box, DS-MITM, meet-in-the-middle, FSE-2008, ASIACRYPT-2010, EUROCRYPT-2013]
---

# 论文复现指南：AES Demirci–Selçuk 中间相遇攻击（DS-MITM）

## 1. 论文信息与边界声明
- **论文**：
  1. Hüseyin Demirci, Ali Aydın Selçuk, *"A Meet-in-the-Middle Attack on 8-Round AES"*（FSE 2008）；
  2. Orr Dunkelman, Nathan Keller, Adi Shamir, *"Improved Single-Key Attacks on 8-Round AES-192 and 9-Round AES-256"*（ASIACRYPT 2010，Differential Enumeration）；
  3. Patrick Derbez, Pierre-Alain Fouque, Jérémy Jean, *"Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting"*（EUROCRYPT 2013，Key-Dependent Sieve，7 轮 AES-128 最优单密钥攻击 $2^{97}$ CP / $2^{92.4}$）。
- **复现范围**：
  1. **真实 128-bit AES-128 3 完整轮 9 字节参数化定理实证**：对 16 组随机 128-bit 密钥，仅凭 9 字节状态参数（72 bit，与剩余 56 bit 密钥完全无关）100% 精确复现全部 255 字节有序差分序列；
  2. **100% 纯黑盒 4 轮 `SR(4,4,4,4)` 仅 16 选择明文 DS-MITM 全密钥恢复**：离线预计算 4 张 4,096 项哈希表，在线仅查询 **1 组 $\delta$-set（16 个选择明文）**，即唯一锁定全部 16 半字节 $K_4$ 并反推恢复完整 64-bit 主密钥（耗时 0.65 秒）。
- **严格边界**：7 轮完整 128-bit AES-128 的 DS-MITM 需 $2^{97}$ 选择明文与 $2^{92.4}$ 时间，不可实用运行；标准单密钥黑盒 10 轮 AES-128 仍无实用破解。

## 2. 论文核心思想
- 对仅第 0 字节遍历的 $\delta$-set，经过中间 $r$ 轮后单个输出字节的有序差分序列 $(z(1)\oplus z(0), \dots, z(2^c-1)\oplus z(0))$ 完全由少量中间状态参数决定（3 完整轮为 9 字节；4 完整轮经差分枚举与密钥筛降至 10 字节）。
- **离线阶段**将所有参数对应的有序差分序列存入哈希表；**在线阶段**仅需 1 组 $\delta$-set 密文，猜年末轮 1 个逆对角轮密钥并做 `InvMC` 线性逆推（$K'_{r-1}$ 在差分中自动消去！），查表即可瞬间筛选出唯一真密钥。

## 3. 平台复现思路与实测结果
- **实现模块**：`src/symagent/analysis/aes_blackbox_mitm.py`（CLI 入口 `symagent aes-blackbox-frontier --mode mitm`）
- **实测结果**：
  - `aes128_3r_param`：真实 128-bit AES-128 3 完整轮 **`16/16`** 随机密钥 255/255 字节 100% 精确匹配（0.33s）；
  - `sr4_16cp_attack`：仅 **16 选择明文**，离线 0.033s + 在线 0.616s，4 列 MITM 匹配数均为 **`[1, 1, 1, 1]`**，同步恢复 $K_0[0] = \text{0x3}$ 与完整 64-bit 主密钥 `30877432d1026706`，独立重加密验证通过。

## 4. 复现关键要点与易错陷阱
- **2-半字节前缀过滤加速**：在线枚举 $2^{16}$ 个 $K_4$ 逆对角候选时，先计算前两个差分 `(d1, d2)` 查 8-bit 前缀集合，可立即剪除约 99.6% 的错误候选，将在线耗时压至 0.6 秒。
- **差分自动消去 $K'_3$**：在 `InvMC` 线性行变换后直接与 `v=0` 做异或，$K'_3$ 恒等抵消，无需额外猜测第 3 轮密钥。

## 5. 复现命令与关联文件
```powershell
symagent aes-blackbox-frontier --mode mitm --seed 42
pytest tests/test_aes_blackbox_mitm_and_divprop.py -k ds_mitm
```
- 实现：`src/symagent/analysis/aes_blackbox_mitm.py`
- 测试：`tests/test_aes_blackbox_mitm_and_divprop.py`
