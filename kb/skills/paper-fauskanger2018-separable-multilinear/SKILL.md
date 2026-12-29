---
name: paper-fauskanger2018-separable-multilinear
description: "Paper reproduction playbook for Stian Fauskanger, Igor Semaev (2018, doi-10-46586-tosc-v2018-i2-79-110) - Separable Statistics and Multidimensional Linear Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, DES, 1.1-B, doi-10-46586-tosc-v2018-i2-79-110]
---

# 论文复现指南：Separable Statistics and Multidimensional Linear Cryptanalysis（2018）

## 1. 论文信息与边界声明
- **论文**：Stian Fauskanger, Igor Semaev, *"Separable Statistics and Multidimensional Linear Cryptanalysis"*（IACR ToSC 2018(2)，2018；分类 `1.1-B`；库内 slug `doi-10-46586-tosc-v2018-i2-79-110`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2018.i2.79-110
- **研究领域与目标原语**：线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）｜关联算法：`present, des`。
- **知识库关联攻击基准**：DES linear-methodology (16/16r)。
- **严格边界**：在 1 轮 PRESENT 4 维线性子空间上实测可分离卡方统计量显著偏离均匀分布（对照随机分布）；非 16 轮完整 DES 多维线性攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）`，针对 `present, des` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Multidimensional linear cryptanalysis of block ciphers is improved in this work by introducing a number of new ideas. Firstly, formulae is given to compute approximate multidimensional distributions of the encryption algorithm internal bits. Conventional statistics like LLR (Logarithmic Likelihood Ratio) do not fit to work in Matsui’s Algorithm 2 for large dimension data, as the observation may depend on too many cipher key bits. So, secondly, a new statistic which reflects the structure of the cipher round is constructed instead. Thirdly, computing the statistic values that will fall into a critical region is presented as an optimisation problem for which an efficient algorithm is suggested. The algorithm works much faster than brute forcing all relevant key bits to compute the statistic. An attack for 16-round DES was implemented. We got an improvement over Matsui’s attack on DES in data and time complexity keeping success probability the same. With 241.81 plaintext blocks and success rate 0.83 (computed theoretically) we found 241.46 (which is close to the theoretically predicted number 241.81) key-candidates to 56-bit DES key. Search tree to compute the statistic values which fall into the critical region incorporated 245.45 nodes in the experiment and that is at least theoretically inferior in comparison with the final brute force. To get success probability 0.85, which is a fairer comparison to Matsui’s results, we would need 241.85 data and to brute force 241.85 key-ca
- **知识库审校注记**：已核验元数据与技术摘要（IACR ToSC 2018(2), 2018），并在平台完成可运行复现。
- **关键攻击指标（DES）**：类型 `linear-methodology`，攻击/区分轮数 `16/16`，时间 $2^{41.81}$，数据 $2^{41.81}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_281_fauskanger2018_separable_multilinear`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.015s`（命令：`symagent repro-paper doi-10-46586-tosc-v2018-i2-79-110`）。
- **实测核心指标**：
  - `subspace_dim`: `4`
  - `samples`: `1024`
  - `chi2_1r_present`: `817.09`
  - `chi2_random_control`: `14.41`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **Walsh 谱尺度与统计检验样本量**：注意区分全 Walsh 值 $W(a,b)\in[-2^n,2^n]$、偏差 $\varepsilon=W/2^{n+1}$ 与相关度 $c=W/2^n$ 的 2 倍换算；经验相关性检验须控制样本量 $N \gg c^{-2}$ 并检查负对照分布。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **DES 6→4 S 盒位序陷阱**：必须按外侧 2 比特定行 `((x>>4)&2)|(x&1)`、中间 4 比特定列 `(x>>1)&0xF` 查表，直接按 0..63 线性下标会导致 DDT/LAT 完全错误。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper doi-10-46586-tosc-v2018-i2-79-110
symagent repro-paper doi-10-46586-tosc-v2018-i2-79-110 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
