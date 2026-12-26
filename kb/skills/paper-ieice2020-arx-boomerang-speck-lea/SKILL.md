---
name: paper-ieice2020-arx-boomerang-speck-lea
description: "Paper reproduction playbook for Efficient Computation of Boomerang Connection Probability for ARX-Based Block Ciphers with Application to SPECK and LEA (2020, doi-10-1587-transfun-2019eap1083): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ARX, boomerang, SPECK, LEA, quartet, empirical, doi-10-1587-transfun-2019eap1083]
---

# 论文复现指南：ARX 分组密码回旋镖连接概率：LEA 轨迹与 SPECK32/64 真实四元组实测（2020）

## 1. 论文信息与边界声明
- **论文**：Dongyeong Kim, Dawoon Kwon, Junghwan Song, *"Efficient Computation of Boomerang Connection Probability for ARX-Based Block Ciphers with Application to SPECK and LEA"*（DOI 10.1587/transfun.2019EAP1083, 2020；分类 `1.1-D`；库内 slug `doi-10-1587-transfun-2019eap1083`）。
- **原始链接**：https://doi.org/10.1587/transfun.2019EAP1083
- **严格边界**：验证 LEA 4 轮 ARX 差分路径并在 4 轮 SPECK32/64 上实测 4096 组 fresh-key 回旋镖四元组回传概率（远高于 2^-32 随机基线）；不含 11+ 轮 ARX BCT 表。

## 2. 核心方法与建模要点
- **ARX 回旋镖特性**：SPECK 与 LEA 等 ARX 密码不含 S 盒，中层回旋镖切换由模加进位相关性驱动，真实四元组回传概率往往显著高于简单上下路径平方乘积。
- **实证四元组验证**：(1) 验证 LEA 4 轮 ARX 差分轨迹（`-14.0`）；(2) 在 4 轮 SPECK32/64 上选取 $\alpha = \text{0x00400000}, \delta = \text{0x00000001}$，直接调用 `SpeckCipher(..., rounds=4)` 对 **4096 组 fresh-key 四元组**执行“加密对 -> 密文异或 $\delta$ -> 解密对 -> 检验明文差是否为 $\alpha$”，实测命中 **175/4096**（经验概率 $2^{-4.549}$，远高于 $2^{-32}$ 随机基线）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.423s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1587-transfun-2019eap1083`
- **lea_4r_diff_log2**：`-14.0`
- **speck32_4r_quartets_tested**：`4096`
- **speck32_4r_boomerang_hits**：`175`
- **speck32_4r_empirical_bct_log2**：`-4.549`
- **random_baseline_log2**：`-32.0`

## 4. 易错陷阱与方法边界
- 测试回旋镖四元组时必须验证解密实现与加密实现严格互逆，且每组四元组使用独立随机密钥。
- 固定单对 $(\alpha, \delta)$ 的经验回传概率包含所有中层路径总和（boomerang switch + ladder switch）。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1587-transfun-2019eap1083 --json`
- [arx_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_ciphers.py)
- [speck.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/speck.py)
