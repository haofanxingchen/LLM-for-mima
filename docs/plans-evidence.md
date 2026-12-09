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
| kind | research / hull / sample / needs_model |
| spec_json | 结构化执行参数 |
| status | proposed / done / blocked |
| experiment_id | 执行后关联实验 |

### evidence

| 字段 | 说明 |
| --- | --- |
| experiment_id / plan_id | 关联对象 |
| kind | `experiment_bundle` / `plan_run` |
| path | 报告/文件路径 |
| sha256 | 文件哈希 |
| payload_json | 配置哈希、报告哈希、git commit、Python/依赖版本、结果摘要 |

## 2. LLM 计划自动入库

`symagent loop --hybrid` 调用 DeepSeek 后，会把推荐方向写成 `plans` 记录：

```text
plan_id=3
kind=needs_model
spec={"type":"needs_model","model_to_build":"SIMON MITM ..."}
status=proposed
```

如果 LLM 标了 `executable` 但 `run_spec` 缺少必要字段，平台会自动改成 `needs_model`。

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

LLM 计划默认 `proposed`，直接 `plan-run` 会要求审批：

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
symagent plan-fill 3 --run --attempts 2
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

- 默认 `max_tokens: 4096`；
- 生成代码超过 200k 字符直接拒绝；
- 禁止 `subprocess/socket/requests/urllib/shutil` import，禁止 `os.system/os.popen/eval/exec`；
- `--attempts` 最多 4 次；
- 修复反馈包含 `verification`、`result`、returncode、stderr 和 stdout 尾部。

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
- 解析最后一个 JSON；
- 只有 `ok=true` 且 `verification.ok=true` 才标记 `done`；
- 记录代码文件 sha256、输出、解析结果到 evidence；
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

## 5. 执行与证据

```powershell
symagent plans
symagent plan-show 4
symagent plan-run 4
symagent evidence --plan 4
```

`plan-run` 会：

1. 按 `spec` 分派到 `pipeline.run_experiment` / hull / sample；
2. 写实验、报告；
3. 把计划状态改成 `done`；
4. 写入 `evidence`：
   - `plan_run`；
   - 实验的 `experiment_bundle`（配置哈希、报告哈希、Python/平台版本）。

如果 `kind=needs_model`，不会硬跑默认实验，而是：

```text
status=blocked
notes=needs_model: implementation required
```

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

- evidence 还没有做签名/时间戳；
- 计划还没有审批流；
- `needs_model` 计划需要人/agent 先实现模型；
- 报告哈希是文件级，不是 Git 级；
- 下一步可加 `plan-approve`、Git commit、Docker 镜像哈希。
