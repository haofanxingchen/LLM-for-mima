# 声明契约：把“能写什么”变成可执行检查

> 代码：`src/symagent/contracts.py`
> 命令：`symagent contract-check <experiment> [--record]`
> API：`/api/contract/<id>`
> LLM 工具：`check_claim_contract`

## 1. 问题

平台已经有独立复核、基准比较、novelty 扫描、复现检查和 LLM 审稿，但这些信息分散在多个表/证据里。写报告或让 LLM 总结时，仍可能出现：

- 把单特征写成 differential/hull 概率；
- 把 hull 下界写成完整 hull；
- 把复现写成“首次/新颖”；
- 把 `partial/timeout` 写成成功；
- 没有 `experiment_bundle` 却声称可复现。

声明契约把这些边界变成**确定性检查**，不依赖 LLM 自觉。

## 2. 契约类型

| 契约 | 触发条件 | 允许 | 禁止/需证据 |
| --- | --- | --- | --- |
| `characteristic` | `method=differential` | 单特征轮数、概率、活跃 S 盒、路径 | 写成 hull、密钥恢复、首次/新颖 |
| `linear-characteristic` | `method=linear` | 线性特征相关性绝对值/符号、路径 | 写成 hull、密钥恢复、首次/新颖 |
| `hull-lower-bound` | `method=*hull` | 固定端点下界、trail 数、gap | 写成完整 hull、密钥恢复、首次/新颖 |
| `monte-carlo` | `method=sample` | 样本数/seed 下的估计、与解析值偏差 | 写成精确概率、密钥恢复 |
| `active-sbox` | `kind=active-sbox`（AES wide-trail） | 最小活跃 S 盒/字节下界、逐轮活跃位置、分支数检查 | 写成具体差分/线性概率、密钥恢复 |
| `recovery-plan` | `kind=recovery-plan` | 活跃恢复 S 盒、猜测位数、Data/Time/Memory 估算 | 声称已执行密钥恢复 |
| `boomerang-characteristic` | `kind=boomerang-characteristic` | 上下 trail、共享中间差、p²q² 估计 | 写成已采样 quartet 概率/已证明 switching |
| `differential-linear-characteristic` | `kind=differential-linear-characteristic` | 差分 p + 线性 c、共享中间掩码、p·c 估计 | 写成已采样 DL 相关系数 |
| `integral-key-recovery` | `kind=integral-key-recovery` | 已验证的 reduced-round Square/积分密钥恢复、恢复密钥与复核 | 写成完整 10 轮 AES 破解、外推 5+ 轮 |
| `fault-key-recovery` | `kind=dfa-key-recovery` | 明确故障模型下的 full-round AES-128 密钥恢复与复核 | 写成标准黑盒 AES 破解、省略故障模型 |
| `blackbox-campaign` | `kind=blackbox-campaign` | 单密钥黑盒 10 轮方法组合探索的负结果、探针与文献边界 | 写成完整/实用黑盒 AES 破解、把 fault/related-key/white-box 计入黑盒、外推 partial-key 局部反演 |
| `method-transfer` | `kind=method-transfer` | 单密钥黑盒 10 轮 AES-128 的 cube/yoyo/subspace/value-MITM/SAT 方法迁移探针与负结果 | 写成完整/实用黑盒 10 轮破解、把 3/4/2 轮探针或 SAT 超时外推到 10 轮、把 SAT 超时写成已解决 |
| `reduced-round-key-recovery` | `kind=reduced-round-key-recovery`（如 5 轮 retracing boomerang） | 已独立复核的 reduced-round 密钥恢复、恢复密钥、数据/时间/内存模型、公开基准对比 | 写成完整 10 轮 AES 破解、外推 6–10 轮、声称首次/新颖/比公开更强 |
| `generic` | 其它/compare | 已记录观察、基准对比 | 超出证据范围的结论 |

## 3. 检查项

| 检查 | 级别 | 规则 |
| --- | --- | --- |
| `status_completed` | error | 只有 completed/done 才能写成功；partial/timeout/failed 不行 |
| `independent_verification` | error（若契约要求） | `verification.ok`/`verified`；hull 接受 estimator 的 `ok+trail_count`；compare 接受 `all_agree` |
| `rounds_recorded` | error | 必须有最佳轮数/rows |
| `evidence_bundle` | error/warn | 有 `experiment_bundle` 且 sha256 完整；缺失 warn |
| `benchmark_comparison` | warn | 没有基准对比则无法判断复现/候选 |
| `novelty_gate` | warn | `candidate_new` 必须有 novelty 扫描/人工查新 |
| `claim_boundary` | info | `within_benchmark` 只能写复现/基线 |
| `reproduction_check` | warn | 没有复现检查时不能写“可复现” |
| `seed_recorded` | warn | 采样实验必须记录 seed |
| `claim_text_scan` | error | 报告/notes 出现未加否定的越界表述 |

## 4. 文本扫描

扫描 `report_path`、实验 `notes`、最佳结果 `message`，匹配三类模式：

- `novelty`：首次/最先/首创/新颖/first/novel；
- `key_recovery`：密钥恢复/全轮攻击/key recovery；
- `hull_exact`：完整 hull/hull 概率/exact hull。

**否定语境**会保留但不报错，例如：

```text
这是复现/基线；不能声称首次，也不是完整密钥恢复。
```

系统识别 `不能/不是/非/未/not/cannot/without` 等标记，不把免责声明误判为越界。扫描结果仍会列出上下文，便于人工复核。

## 5. 命令

```powershell
symagent contract-check 49
symagent contract-check 57 --record
symagent contract-check 49 --json
symagent contract-check 49 --out data\reports\contract-49.md
```

返回码：`0` = pass/warn（无 error），`1` = fail。

`--record` 会写入 `claim_contract_check` 证据，payload 包含 checks、allowed_claims、unsupported_phrases。

## 6. 实测

### 实验 #49（SM4 5 轮差分）

```text
verdict = warn
status_completed ✅
independent_verification ✅
evidence_bundle ✅ (sha256 ok, signature ok)
benchmark_comparison ✅ within_benchmark
reproduction_check ⚠️ 未做
claim_text_scan ✅
允许：已独立复核的 sm4 5 轮差分特征；概率=2^(-12.0)
允许：平台复现/基线（不构成新攻击）
```

### 实验 #57（SM4 5 轮 hull 下界）

```text
verdict = warn
independent_verification ✅（estimator ok + trail_count=1）
benchmark_comparison ⚠️ hull 暂无基准对比
允许：固定端点 sm4/differential-hull 5 轮 hull 下界；
      best=2^(-12.0)；lower=2^(-12.0)；gap=0.0 bit
禁止：把固定端点下界写成完整 hull 概率
```

### 失败实验

`partial/failed/abandoned` 直接 fail；这是有意设计，防止把预算截断写成成功。

## 7. 与 campaign/review 的集成

- `campaign.run_step` 在每个有实验的步骤后自动 `contract-check --record`；
- 契约结果进入 reflection context；prompt 明确：`claim_contract.verdict=fail` 时只能写“证据不足/需补检查”；
- `llm_review` 仍是独立审稿，不读取契约结论作为“自动通过”；
- 人工/LLM 都不能通过修改契约把 fail 变 pass；只能补证据或改声明。

## 8. 边界

1. **文本扫描不是语义证明**：否定识别是启发式，长报告仍可能漏检/误检；
2. **不验证数学正确性**：独立复核负责数值，契约负责“声明-证据匹配”；
3. **hull estimator 的复核语义**：当前把 `ok+trail_count` 视为估计器成功，仍建议对关键结果做复现；
4. **没有第三方时间戳**：证据签名仍是本地 HMAC，不是公证；
5. **契约类型有限**：当前 14 类契约已含 `integral-key-recovery`、`fault-key-recovery`、`blackbox-campaign`、`method-transfer`、`reduced-round-key-recovery` 等；如需新模型，应扩展 `CONTRACTS` 并补测试，不能放宽已有边界。

## 9. 参考

- MechCrypto：explicit task contracts + independent verification gate（ePrint 2026/3050）
- PaperBench：rubric-based grading，执行与评分分离
- DescryptTool：Observer/Orchestrator 权限分离
- 本平台 `docs/novelty.md`、`docs/review.md`
