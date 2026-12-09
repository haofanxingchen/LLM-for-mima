# 研究计划与证据链

> 目的：把 LLM 的“想法”变成可执行计划，把执行结果变成可追溯证据，而不是只留一段聊天记录。

## 1. 数据模型

### plans

| 字段 | 说明 |
| --- | --- |
| slug | 计划唯一标识 |
| title | 标题 |
| source | `llm` / `human` / `agent` |
| hypothesis_key | 对应假设 |
| kind | research / hull / linear_hull / sample / workspace_script / needs_model |
| spec_json | 结构化执行参数（创建时可校验字段和范围） |
| status | proposed / approved / filled / scaffolded / done / partial / failed / blocked / rejected |
| experiment_id | 执行后关联实验 |

### evidence

| 字段 | 说明 |
| --- | --- |
| experiment_id / plan_id | 关联对象 |
| kind | `experiment_bundle` / `plan_run` |
| path | 报告/文件路径；workspace 生成代码会指向 `data/evidence/` 不可变快照 |
| sha256 | 文件哈希；`evidence-verify` 可重算 |
| payload_json | 配置哈希、报告哈希、git commit/dirty、源码树哈希、Python/依赖版本、结果摘要 |

## 2. LLM 计划自动入库

`symagent loop --hybrid` 调用 DeepSeek 后，会把推荐方向写成 `plans` 记录：

```text
plan_id=3
kind=needs_model
spec={"type":"needs_model","model_to_build":"SIMON MITM ..."}
status=proposed
```

如果 LLM 标了 `executable` 但 `run_spec` 缺少必要字段，平台会自动改成 `needs_model`。

如果 `run_spec` 合法、但当前候选没有 direct pilot，平台会把计划标成 `proxy`（`spec.proxy=true`）：它仍然可以产出平台基线实验，但明确不验证迁移假设本身。

## 3. 人工添加可执行计划

```powershell
symagent plan-add --title "GIFT 3-round" --spec-file workspace\plan.json
```

`workspace/plan.json`：

```json
{
  "type": "research",
  "cipher": "gift",
  "method": "differential",
  "max_rounds": 3,
  "engine": "cpsat",
  "timeout": 30
}
```

## 3.1 Web 查看

```text
http://127.0.0.1:8000/plans
http://127.0.0.1:8000/plans/<id>
```

页面显示计划状态、spec、关联实验和证据哈希。  
详情页提供按钮：审批、生成模型骨架、执行计划、拒绝。  
证据可以点进 `/evidence/<id>`，查看完整 payload、sha256、关联实验/计划。  
实验详情页也直接显示证据链。

## 4. 审批与骨架

LLM 计划默认 `proposed`。`plan-run` 和 `plan-fill` 都会要求审批；`plan-fill --force` 只用于明确调试：

```powershell
symagent plan-approve 3
symagent plan-run 3
```

拒绝：

```powershell
symagent plan-reject 3 --reason "方向重复/优先级不够"
```

`needs_model` 计划可以生成 workspace 骨架：

```powershell
symagent plan-scaffold 3
```

输出：

```text
workspace/plans/<slug>/model.py
workspace/plans/<slug>/README.md
```

同时自动创建一个子计划：

```text
<原计划标题> — workspace run
type=workspace_script
path=plans/<slug>/model.py
```

`model.py` 提供 `run()` / `self_check()` 契约；LLM 或人填完后，直接对子计划执行 `plan-run`。

也可以让 DeepSeek 自动填写并执行：

```powershell
symagent plan-fill 3 --run --attempts 2 --max-seconds 600 --max-tokens 12000
```

流程：

1. LLM 读取计划 spec/scaffold；
2. 生成完整 `model.py`；
3. AST 检查禁止的 import/API；
4. 写入 workspace；
5. 执行子计划；
6. 如果验证失败，把 stdout/verification 反馈给 LLM 再修一次；
7. 成功/失败都写 evidence。

预算与安全：

- 默认 `max_tokens: 4096`；`--max-seconds` / `--max-tokens` 控制整个填写+修复循环；
- 生成代码超过 200k 字符直接拒绝；
- 禁止 `subprocess/socket/requests/urllib/shutil/ctypes/importlib/pickle/marshal` import，禁止 `os.system/os.popen/eval/exec/__import__/compile`；
- `--attempts` 最多 4 次；
- 修复反馈包含 `verification`、`result`、returncode、stderr 和 stdout 尾部；
- workspace 执行环境会剔除 `KEY/TOKEN/SECRET/PASSWORD/CREDENTIAL` 变量，并把 `SYMAGENT_ENV` 指向不存在的文件，防止生成代码通过 `load_config()` 重新读取 `.env`；
- 静态检查拒绝 `open`、`Path.read_text/read_bytes/write_text/write_bytes`、`os.environ/os.getenv` 等直接读文件的入口；
- 这是**进程级、尽力而为**的隔离，不是容器/沙箱；真正执行不可信代码仍应使用 Docker/受限用户。

实测一次 SIMON MITM 计划：

```text
filled attempt=1
run ok=true
toy MITM found_key=1997 expected_key=1997
verification.ok=true
```

## 4.1 Workspace Script：LLM 写代码，平台可复现执行

计划 spec：

```json
{
  "type": "workspace_script",
  "path": "plans/<slug>/model.py",
  "args": [],
  "timeout": 60
}
```

`model.py` 必须向 stdout 打印一个 JSON：

```json
{
  "ok": true,
  "result": {"...": "..."},
  "verification": {"ok": true, "method": "independent check"}
}
```

平台会：

- 在 workspace 内执行脚本；
- 捕获 stdout/stderr/returncode；
- 解析最后一个包含 `ok`/`verification` 的 JSON；
- 严格要求 `ok` 和 `verification.ok` 都是布尔值，且都为 `true` 才标记 `done`；
- 记录代码文件 sha256、输出、解析结果到 evidence，并把代码复制到 `data/evidence/` 不可变快照；
- 超时/解析失败/验证失败都标记 `failed`，不会自动当成功。

## 4.2 Hull 实验也进实验库

```powershell
symagent hull --cipher present --method linear --rounds 5 --max-trails 3 --record
```

`plan-run` 执行 hull / linear_hull 时也会调用同一条 `pipeline.run_hull_experiment`：

- 写 `experiments`；
- 生成 hull 报告；
- 写 `experiment_bundle` 证据；
- 计划通过 `experiment_id` 关联实验。

GPU/CPU 固定差分采样同样可以入库：

```powershell
symagent sample --cipher gift --rounds 4 --input-diff 0000f60000000000 \
  --output-diff 4400220010000000 --samples 1000000 --record
```

`plan-run` 的 `sample` 计划会调用 `pipeline.run_sample_experiment`，生成采样报告并记录证据。

## 4.3 实验重放

```powershell
symagent experiment-replay 31
```

从 `experiments.config_json` 读取 cipher/method/rounds/engine/timeout 等参数，重跑一个新实验；新实验的 config 里记录 `replay_of`，原实验不被覆盖。Web 实验详情页也有“按配置重跑”和“重跑并对比”按钮。

更强的复现检查：

```powershell
symagent experiment-reproduce 35
```

它会重放实验并对比关键字段（轮数、概率、下界、gap、活跃盒、输入/输出差分），把 `reproduction_check` 证据挂到原实验上。不一致时返回非 0，并列出 `mismatches`。

默认只把**可复现指标**（轮数、概率、下界、gap、活跃盒、复核状态）作为硬性一致条件；不同最优 trail 的 `input_diff/output_diff` 记为 `informational_differences`。需要严格一致时加：

```powershell
symagent experiment-reproduce 31 --strict
```

实测：

```text
#31 SIMON 8 轮: ok=true，trail mask 可不同
#37 SM4 4 轮:   ok=true，指标和 trail 均一致
#25 GIFT hull:  ok=true，trail mask 可不同
#10 PRESENT 10 轮: ok=true，输入差分可不同
```

## 4.4 证据清单导出

```powershell
symagent evidence-export --out data/exports/evidence-manifest.json
```

导出内容包含每条证据的 payload、路径、sha256、关联实验/计划、文件完整性和本地签名状态；同时记录清单自身的 sha256。API：

```text
/api/evidence/manifest?limit=100
```

## 5. 执行与证据

```powershell
symagent plans
symagent plan-show 4
symagent plan-run 4
symagent plan-run-approved --limit 5   # 只执行 approved 计划
symagent evidence --plan 4
symagent evidence-verify --all
```

`plan-run` 会：

1. 按 `spec` 分派到 `pipeline.run_experiment` / hull / sample；
2. 写实验、报告；
3. 把计划状态改成 `done`；
4. 写入 `evidence`：
   - `plan_run`；
   - 实验的 `experiment_bundle`（配置哈希、报告哈希、Python/平台版本）。

如果实验只完成部分目标轮数（例如 `max_rounds=8` 但预算内只跑到 4 轮），实验和计划会标为 `partial`，不会标 `done`。

如果 `kind=needs_model`，不会硬跑默认实验，而是：

```text
status=blocked
notes=needs_model: implementation required
```

## 5.1 本地签名

```powershell
symagent evidence-sign --all
symagent evidence-verify --all
```

每条新证据会写入：

- `signature`：HMAC-SHA256(kind/path/sha256/payload/关联对象)；
- `key_id`：签名密钥指纹；
- `signed_at`：签名时间。

密钥保存在 gitignored 的 `data/evidence-signing.key`。这是**本地可篡改检测**，不是第三方公证/可信时间戳；它能发现数据库 payload 或证据文件被改动，但不能证明“某时间点全世界都看过”。

## 6. 证据链的意义

每个结果至少能回答：

- 哪个计划产生的？
- 哪个实验/报告？
- 配置是什么？
- 报告文件哈希是多少？
- 是否经过独立复核？
- 用的是哪个引擎？

这比“LLM 说跑过了”可靠得多。

## 7. 当前边界

- evidence 已有 sha256、不可变快照和本地 HMAC 签名，但仍没有第三方可信时间戳/公证；
- 计划有审批状态与已审批队列，但没有多用户权限模型；
- `needs_model` 计划需要人/agent 先实现模型；
- 证据记录 Git commit、dirty 状态和源码树哈希，但还不是完整 Git 补丁；
- 下一步可加签名、Docker 镜像哈希、SBOM 和独立复现容器。
