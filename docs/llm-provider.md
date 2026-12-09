# LLM 提供商配置：DeepSeek 与后续切换

## 1. 当前配置

平台已接入 DeepSeek 作为智能体核心：

```text
provider: deepseek
base_url: https://api.deepseek.com/v1
model: deepseek-chat
api_key_env: DEEPSEEK_API_KEY
```

检查：

```powershell
symagent llm
```

连通性测试：

```powershell
symagent llm --test
```

智能体：

```powershell
symagent agent --goal "检索 PRESENT 差分基准，跑一个小实验并复核" --max-tool-rounds 4
```

## 2. 密钥存放

真实密钥只放在：

```text
.env
```

`.env` 已加入 `.gitignore`，不会提交。仓库中只保留：

```text
.env.example
```

字段：

```text
DEEPSEEK_API_KEY=sk-...
```

不要把密钥写进 `configs/platform.yaml`、README、测试或提交记录。

## 3. 更换密钥

编辑 `.env`：

```text
DEEPSEEK_API_KEY=新密钥
```

重启命令或新开终端即可。`load_config()` 会自动读取 `.env`。

也可以临时用环境变量覆盖：

```powershell
$env:DEEPSEEK_API_KEY = "新密钥"
```

## 4. 更换模型

只换模型，不换公司：

```powershell
$env:SYMAGENT_LLM_MODEL = "deepseek-reasoner"
symagent llm --test
```

或在 `.env` 中：

```text
SYMAGENT_LLM_MODEL=deepseek-reasoner
```

## 5. 更换模型公司

`configs/providers.yaml` 已内置：

- DeepSeek
- OpenAI
- Moonshot
- Qwen / DashScope
- Ollama
- 自定义 OpenAI-compatible

切换：

```powershell
$env:SYMAGENT_LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = "sk-..."
$env:SYMAGENT_LLM_MODEL = "gpt-4o-mini"
symagent llm --test
```

或修改 `configs/platform.yaml`：

```yaml
llm:
  provider: "openai"
  api_key_env: "OPENAI_API_KEY"
  model: "gpt-4o-mini"
```

## 6. 配置优先级

1. 环境变量（最高）
2. `.env`
3. `configs/platform.yaml`
4. `configs/providers.yaml`
5. 内置默认值

常用环境变量：

```text
SYMAGENT_LLM_PROVIDER
SYMAGENT_LLM_BASE_URL
SYMAGENT_LLM_MODEL
SYMAGENT_LLM_API_KEY
SYMAGENT_LLM_API_KEY_ENV
```

## 7. Token 使用统计

每次 LLM 调用会记录到 `llm_usage`：

- provider / model；
- purpose：`agent` / `agent_summary` / `planner` / `plan_fill` / `llm_test`；
- prompt / completion / total tokens。

查看：

```powershell
symagent usage
symagent usage --since 2026-12-09 --recent 20
```

Web：

```text
http://127.0.0.1:8000/usage
```

API：

```text
/api/usage?since=2026-12-09
```

预算：

- `plan-fill --max-seconds 600 --max-tokens 12000`：限制一次填写/修复循环；
- `agent --autonomous --max-tokens 20000 --max-seconds 1800`：限制一次自主会话；
- `plan-run-approved --limit 5`：只批量执行已审批计划，避免 LLM 无限扩张。

这用于监控长时间自主运行的成本，而不是让 LLM 无限制调用。

## 8. 接口边界

当前 LLM 客户端是 **OpenAI-compatible chat completions**：

```text
POST {base_url}/chat/completions
```

因此任何兼容该接口的服务都可以直接接入；不兼容的服务需要新增 adapter，而不是把 key 硬编码进业务代码。
