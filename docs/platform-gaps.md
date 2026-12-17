# 平台能力与缺口审计

> 生成时间：2026-12-17T22:32:45。本报告从 live capability registry 派生，不是功能宣传；`analysis` 只统计真正能跑的搜索方法（不含 vector/component 校验）。

## 0. 结论

- 算法档案 43 个；有可执行分析能力的 **43 个**（结构模型 43：完整/未标注 18 + reduced-round 21 + component 4；经验采样 0），完全无分析的 **0 个**。
- 方法规划层：38 个算法含 generic method-planner（仅规划，不是特征/证明）。
- 已实现搜索：differential / linear / hull / sample / integral / division-property / impossible-differential / hash-differential / message-modification；AES 已加入 3 轮积分区分器与 4 轮 Square 积分密钥恢复（真实 reduced-round 密钥恢复，非 generic planner）；另有通用 SPN、TWINE/LBlock、AES active-byte、LEA/CHAM/SPARX ARX、PRESENT/GIFT/RECTANGLE 的 division property 与不可能差分、MD5 单步消息修改。
- 方法家族覆盖：differential 38/38、linear 38/38、integral 38/38、impossible-differential 38/38、boomerang-rectangle 38/38、differential-linear 38/38、key-recovery 32/32、hash-differential 5/5
- 平台层：75 个 agent 工具、14 类声明契约、6/17 个外部后端可用、32 个 Web 页面。

**判断：知识库已较完整，求解层已覆盖 43 个结构模型，但真正可运行的密钥恢复目前只有 AES 4 轮 Square 等少数专用模型；限制平台产出新攻击/新区分器的仍是通用算法 IR、5+ 轮积分/不可能/回旋镖/差分-线性自动搜索、Hash 模差分和通用自动密钥恢复拼接层。**

## 1. 算法级能力矩阵

| 算法 | 家族 | 结构搜索 | 经验采样 | 缺口 |
| --- | --- | --- | --- | --- |
| ascon | aead | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| grain-128aead | aead | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| aes | block | blackbox-campaign, boomerang, differential, differential-linear, fault-analysis, impossible-differential, integral, key-recovery, linear, method-transfer, retracing-boomerang | - | - |
| belt | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| cham | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| clefia | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| craft | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| camellia | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| des | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| gift | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear, linear-hull | - | - |
| hight | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| lblock | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| lea | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| led | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| midori | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| present | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear, linear-hull | - | - |
| prince | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| piccolo | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| rectangle | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| simon | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| skinny | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| sm4 | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| sparx | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| speck | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| tea | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| twine | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| warp | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| xtea | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| alzette | component | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| md5 | hash | hash-differential, message-modification | - | - |
| photon | hash | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| sha1 | hash | hash-differential, message-modification | - | - |
| sha256 | hash | hash-differential, message-modification | - | - |
| sha3 | hash | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| sha512 | hash | hash-differential, message-modification | - | - |
| sm3 | hash | hash-differential, message-modification | - | - |
| gimli | permutation | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| xoodoo | permutation | boomerang, differential, differential-linear, impossible-differential, integral, linear | - | - |
| chacha20 | stream | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| grain-128 | stream | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| salsa20 | stream | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| trivium | stream | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |
| zuc | stream | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear | - | - |

## 2. 方法家族覆盖

| 方法家族 | 有实现的算法数 | 目标算法数 | 缺口 |
| --- | ---: | ---: | --- |
| differential | 38 | 38 | 0 |
| linear | 38 | 38 | 0 |
| integral | 38 | 38 | 0 |
| impossible-differential | 38 | 38 | 0 |
| boomerang-rectangle | 38 | 38 | 0 |
| differential-linear | 38 | 38 | 0 |
| key-recovery | 32 | 32 | 0 |
| hash-differential | 5 | 5 | 0 |

## 3. 平台层审计

| 层 | 现有 | 缺口 |
| --- | --- | --- |
| 数据层 | SQLite + FTS5 + 26 方法卡 + 56 模板 | 向量/语义检索、全文表格抽取 |
| 求解层 | 6 个已接后端（PySAT/CP-SAT/Z3/MILP）+ AES Square/wide-trail | 通用算法 IR、5+ 轮积分/不可能/回旋镖、ARX 精确模型 |
| 执行层 | 149 实验、153 证据、10 计划 | 任务队列、并行实验、失败预算调度 |
| 智能体层 | 75 工具、0 会话 | 研究主任多角色、树搜索、自动评审/写作 |
| 评测层 | agent eval / ablation / 安全游戏 | 盲测区分器 benchmark、LLM 新发现 benchmark |
| 展示层 | 32 个页面 | 能力矩阵/缺口/队列可视化 |

## 4. 关键缺口（按对“新攻击/新区分器”的影响排序）

### P0：没有它就只能做样板

1. **通用算法 IR / 约束编译器**：`spn.py` 覆盖 RECTANGLE/SKINNY/LED/MIDORI，`twine_trail.py`/`warp_trail.py`/`lblock_trail.py`/`piccolo_trail.py` 覆盖 GFN/Feistel，但 AES/ARX/stream/Hash 仍各自为政；下一步应统一为 `算法描述 -> DDT/LAT/比特置换或 GF(2) 线性层 -> SAT/SMT/MILP/CP`。
2. **积分 / 不可能差分 / 回旋镖 / 差分-线性搜索**：已有 PRESENT/GIFT/RECTANGLE 的 division property 与 impossible 证明器、AES 的 3 轮积分区分器与 4 轮 Square 密钥恢复；但 5+ 轮积分部分和、AES 8-bit S-box 通用 division property、真实回旋镖/差分-线性搜索仍缺。
3. **密钥恢复层**：已有 `attack-cost` 计算器和 AES 4 轮 Square 端到端密钥恢复（含独立复核与专用 claim contract）；但还没有通用的“区分器 -> 外围轮 -> 预猜测密钥 -> 密钥排序”自动拼接。

### P1：决定研究吞吐

4. **Hash 模差分 / 消息修改**：已有 MD5/SHA-1/SM3 全摘要差分采样，MD5/SHA-1 单步消息修改，以及 SM3 compression trace；但完整碰撞路径和 SHA-1/SM3 全轮 message modification 仍未实现。
5. **盲测发现 benchmark**：现有 safety game 能验证攻击，但缺少“隐藏答案、按轮数/数据/时间评分”的 suite。
6. **并行任务队列**：长求解器任务仍同步阻塞；缺少队列、超时预算、失败重试。

### P2：决定研究质量

7. **多角色研究主任**：scout/theorist/modeler/experimenter/verifier/critic/writer；目前 agent 是单循环 + campaign。
8. **全文/表格抽取**：摘要级候选已可用，但 Time/Data/Memory/balanced bits 仍靠人工读表。
9. **证据/契约扩展**：已为 reduced-round 积分密钥恢复增加专门 claim contract（integral-key-recovery，`contracts.py`，共 10 类）；统计区分器和其他专用攻击仍需补充契约。

## 5. 攻击记录一致性抽查

- 检查 214 条攻击记录；变体名精确匹配 183 条；发现 **0** 条需要人工复核。
- 口径：`time_log2 >= 变体密钥位数` 视为没有密钥搜索收益；`data_log2 > 分组位数` 视为超过全码本；轮数/概率只做区间检查。

本轮未发现算术不一致；`--attack` 可把任一记录转成成本估算。

## 6. 建议的下一步

1. 把 AES 4 轮 Square 攻击扩展为 5–6 轮积分部分和/密钥猜测顺序规划（先做成本模型与边界）；
2. 做一个通用 SPN/ARX IR 并接 CP-SAT；把 AES 8-bit S-box 的 division property / monomial prediction 纳入积分搜索；
3. 把 `zero`/`mpt` 作为外部进程接成 integral/impossible 后端；
4. 用 `attack-cost` + `distinguisher-eval` 把已有 trail 升级为 attack candidate；
5. 补盲测 discovery benchmark、多角色 campaign 与更多专用 claim contract。
