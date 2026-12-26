# 平台能力与缺口审计

> 生成时间：2026-12-26T20:30:28。本报告从 live capability registry 派生，不是功能宣传；`analysis` 只统计真正能跑的搜索方法（不含 vector/component 校验）。

## 0. 结论

- 算法档案 56 个；有分析搜索能力的 **56 个**，只能做参考实现/组件校验的 **0 个**。
- 已实现搜索：differential / linear / hull / sample / integral / division-property / impossible-differential / hash-differential / message-modification；本轮新增通用 SPN、TWINE/LBlock、AES active-byte、LEA/CHAM/SPARX ARX、PRESENT/GIFT/RECTANGLE 的 division property 与不可能差分、MD5 单步消息修改。
- 方法家族覆盖：differential 40/56、linear 17/56、integral 10/56、impossible-differential 7/56、boomerang-rectangle 7/56、differential-linear 8/56、key-recovery 7/56
- 平台层：78 个 agent 工具、9 类声明契约、5/17 个外部后端可用、45 个 Web 页面。

**判断：知识库已较完整，求解层已从 5 个算法扩到 56 个，但仍集中在 differential/linear；真正限制平台产出新攻击/新区分器的是积分/不可能/回旋镖、Hash 模差分和自动密钥恢复层。**

## 1. 算法级能力矩阵

| 算法 | 家族 | 已实现搜索 | 缺口 |
| --- | --- | --- | --- |
| ascon | aead | differential, integral | linear, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| chacha20-poly1305 | aead | aead-nonce-reuse-forgery | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| grain-128aead | aead | cube | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| aes | block | differential, integral | linear, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| aria | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| belt | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| cham | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| clefia | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| craft | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| camellia | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| des | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| deoxys-bc | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| gift | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear, linear-hull, sample, zero-correlation-linear | - |
| hight | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| lblock | block | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| lea | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| led | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear, zero-correlation-linear | - |
| lowmc | block | integral | differential, linear, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| midori | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear, zero-correlation-linear | - |
| present | block | boomerang, differential, differential-hull, differential-linear, impossible-differential, integral, key-recovery, linear, linear-hull, zero-correlation-linear | - |
| prince | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear, zero-correlation-linear | - |
| piccolo | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| qarma64 | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| rectangle | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear, zero-correlation-linear | - |
| simon | block | differential, differential-hull, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| skinny | block | boomerang, differential, differential-linear, impossible-differential, integral, key-recovery, linear, zero-correlation-linear | - |
| sm4 | block | differential, differential-hull, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sparx | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| speck | block | differential, linear, rotational-xor | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| serpent | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| tea | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| twine | block | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| warp | block | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| xtea | block | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| alzette | component | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| blake2s | hash | hash-differential | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| blake3 | hash | hash-differential | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| md5 | hash | hash-differential, message-modification | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| photon | hash | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| ripemd128 | hash | hash-differential | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sha1 | hash | hash-differential, message-modification | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sha256 | hash | hash-differential, message-modification | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sha3 | hash | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sha512 | hash | hash-differential, message-modification | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| sm3 | hash | hash-differential | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| chaskey | mac | differential-linear | differential, linear, integral, impossible-differential, boomerang-rectangle, key-recovery |
| poly1305 | mac | algebraic-forgery | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| siphash | mac | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| gimli | permutation | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| poseidon2 | permutation | algebraic-cico | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| xoodoo | permutation | differential, linear | integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| chacha20 | stream | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| grain-128 | stream | cube | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| salsa20 | stream | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| trivium | stream | cube | differential, linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |
| zuc | stream | differential | linear, integral, impossible-differential, boomerang-rectangle, differential-linear, key-recovery |

## 2. 方法家族覆盖

| 方法家族 | 有实现的算法数 | 目标算法数 | 缺口 |
| --- | ---: | ---: | --- |
| differential | 40 | 56 | 16 |
| linear | 17 | 56 | 39 |
| integral | 10 | 56 | 46 |
| impossible-differential | 7 | 56 | 49 |
| boomerang-rectangle | 7 | 56 | 49 |
| differential-linear | 8 | 56 | 48 |
| key-recovery | 7 | 56 | 49 |

## 3. 平台层审计

| 层 | 现有 | 缺口 |
| --- | --- | --- |
| 数据层 | SQLite + FTS5 + 40 方法卡 + 60 模板 | 向量/语义检索、全文表格抽取 |
| 求解层 | 5 个已接后端（PySAT/CP-SAT/Z3/MILP） | 通用算法 IR、积分/不可能/回旋镖、ARX 精确模型 |
| 执行层 | 127 实验、145 证据、16 计划 | 任务队列、并行实验、失败预算调度 |
| 智能体层 | 78 工具、3 会话 | 研究主任多角色、树搜索、自动评审/写作 |
| 评测层 | agent eval / ablation / 安全游戏 | 盲测区分器 benchmark、LLM 新发现 benchmark |
| 展示层 | 45 个页面 | 能力矩阵/缺口/队列可视化 |

## 4. 关键缺口（按对“新攻击/新区分器”的影响排序）

### P0：没有它就只能做样板

1. **通用算法 IR / 约束编译器**：`spn.py` 覆盖 RECTANGLE/SKINNY/LED/MIDORI，`twine_trail.py`/`warp_trail.py`/`lblock_trail.py`/`piccolo_trail.py` 覆盖 GFN/Feistel，但 AES/ARX/stream/Hash 仍各自为政；下一步应统一为 `算法描述 -> DDT/LAT/比特置换或 GF(2) 线性层 -> SAT/SMT/MILP/CP`。
2. **积分 / 不可能差分 / 回旋镖 / 差分-线性搜索**：已有 PRESENT/GIFT/RECTANGLE 的 division property 与 impossible 证明器，但覆盖仍窄；回旋镖/差分-线性仍为 0。
3. **密钥恢复层**：已有 `attack-cost` 计算器，但还没有“区分器 -> 外围轮 -> 预猜测密钥 -> 密钥排序”的自动拼接。

### P1：决定研究吞吐

4. **Hash 模差分 / 消息修改**：已有 MD5/SHA-1/SM3 全摘要差分采样，MD5/SHA-1 单步消息修改，以及 SM3 compression trace；但完整碰撞路径和 SHA-1/SM3 全轮 message modification 仍未实现。
5. **盲测发现 benchmark**：现有 safety game 能验证攻击，但缺少“隐藏答案、按轮数/数据/时间评分”的 suite。
6. **并行任务队列**：长求解器任务仍同步阻塞；缺少队列、超时预算、失败重试。

### P2：决定研究质量

7. **多角色研究主任**：scout/theorist/modeler/experimenter/verifier/critic/writer；目前 agent 是单循环 + campaign。
8. **全文/表格抽取**：摘要级候选已可用，但 Time/Data/Memory/balanced bits 仍靠人工读表。
9. **证据/契约扩展**：给密钥恢复和统计区分器增加专门的 claim contract。

## 5. 攻击记录一致性抽查

- 检查 202 条攻击记录；变体名精确匹配 171 条；发现 **0** 条需要人工复核。
- 口径：`time_log2 >= 变体密钥位数` 视为没有密钥搜索收益；`data_log2 > 分组位数` 视为超过全码本；轮数/概率只做区间检查。

本轮未发现算术不一致；`--attack` 可把任一记录转成成本估算。

## 6. 建议的下一步

1. 先实现 `attack-cost` 与 `platform-gaps`（本轮已做），让“区分器 -> 攻击成本”可计算；
2. 再做一个通用 SPN IR（PRESENT/GIFT/RECTANGLE/SKINNY）并接 CP-SAT；
3. 把 `zero`/`mpt` 作为外部进程接成 integral/impossible 后端；
4. 用 `attack-cost` + `distinguisher-eval` 把已有 trail 升级为 attack candidate；
5. 最后做 blind discovery benchmark 和多角色 campaign。
