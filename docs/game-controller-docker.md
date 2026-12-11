# 容器化 Game Controller

> 文件：`docker/game-controller.Dockerfile`、`docker/docker-compose.game.yml`
> 脚本：`scripts/game_controller_docker.ps1`
> 客户端：`SYMAGENT_GAME_URL` + `SYMAGENT_GAME_TOKEN`

## 1. 为什么容器化

本地 controller 解决了“key 不落 SQLite”，但仍与平台同机同用户。容器化目的是：

- 把 key/seed 限定在 controller 容器内；
- 固定 Python/依赖环境；
- 端口只暴露给本机/受控网络；
- 为后续 CryptanalysisBench 式“adversary vs challenger”打基础。

**仍不是生产安全服务**：没有 TLS、细粒度认证、审计、资源配额或多租户隔离。

## 2. 启动

```powershell
# 需要 Docker Desktop
$env:GAME_TOKEN = "replace-with-a-long-random-token"
.\scripts\game_controller_docker.ps1 start

# 让 SymAgent 客户端连接
$env:SYMAGENT_GAME_URL = "http://127.0.0.1:8765"
$env:SYMAGENT_GAME_TOKEN = $env:GAME_TOKEN

symagent game-start --game differential --cipher gift --rounds 4
symagent game-list
```

停止/查看：

```powershell
.\scripts\game_controller_docker.ps1 status
.\scripts\game_controller_docker.ps1 logs
.\scripts\game_controller_docker.ps1 stop
```

不设置 `GAME_TOKEN` 时 controller 无认证（仅限本机 demo）。

### 2.1 实测（2026-12-11）

在 WSL Ubuntu 26.04 / Docker 29.1.3 中实际构建并运行（`docker run`；该 WSL 未装 compose 插件，compose 文件未实跑）：

```text
image: symagent-game-controller:0.1
health: {"ok": true, "sessions": 0}
POST /sessions -> controller_session=1
POST /sessions/1/query -> ciphertext
POST /sessions/1/submit -> won=true, estimate=2^-10.97, lower=2^-11.69
无 token GET /sessions -> 401
Windows SymAgent client -> Docker controller:
  start/query/submit -> won=true, estimate=2^-11.55, lower=2^-12.43
```

Docker Hub 在部分网络不可达时，可用镜像：

```powershell
docker pull docker.m.daocloud.io/library/python:3.12-slim
docker build --build-arg PYTHON_IMAGE=docker.m.daocloud.io/library/python:3.12-slim `
  -f docker/game-controller.Dockerfile -t symagent-game-controller:0.1 .
```

## 3. 手工 docker compose

```powershell
$env:GAME_TOKEN = "..."
docker compose -f docker/docker-compose.game.yml up -d --build
docker compose -f docker/docker-compose.game.yml ps
docker compose -f docker/docker-compose.game.yml down
```

镜像只复制 `src/`，用 `PYTHONPATH=/app/src` 运行 `symagent.game_controller`，不需要 OR-Tools/PySAT/Flask。

## 4. 认证

- controller 读取 `GAME_TOKEN` 或 `--token`；
- 客户端发送 `X-Game-Token`；
- `/health` 不要求 token（便于 healthcheck），其余 `/sessions*` 需要；
- token 错误返回 401；
- CLI 自动启动本地 controller 时会生成随机 token 并写入 `data/game-controller.json`（gitignored）。

## 5. 与本地 controller 的区别

| 项 | 本地自动启动 | Docker |
| --- | --- | --- |
| key 所在 | 子进程内存 | 容器内存 |
| 认证 | 自动 token | `GAME_TOKEN` |
| 依赖 | 当前 venv | 固定 slim 镜像 |
| 网络 | 127.0.0.1 随机端口 | 8765 映射 |
| 适用 | 日常开发 | 演示/隔离 |

## 6. 盲测模式

`agent-eval --suite blind` 只给 agent：

```text
start_game / game_query / game_submit / finish
```

不给 KB、求解器、分析工具。当前 blind 任务是一个**接口 smoke test**：

- 启动 GIFT 4 轮 differential；
- 查询一个明文；
- 提交已知差分；
- 检查是否 won、是否只用了游戏工具。

它不是“盲测发现新差分”——那需要更大的查询预算和搜索策略。真正的盲测应：

1. 隐藏 KB/分析工具；
2. 给足够 oracle 预算；
3. 让 agent 自己选择输入差分/输出差分；
4. 用多个新 key 重放；
5. 记录 query/trace 和失败原因。

## 7. 下一步

1. 给容器加 API token 轮换、CORS/限流、只读文件系统；
2. 把 controller 与 challenger 拆成两个容器（adversary 不能读 challenger 内存）；
3. 接 CryptanalysisBench 的 Harbor 任务格式；
4. 支持 TKR partial-key guess 和 IND-CCA/forgery；
5. 把 blind 任务扩成 10+ 个，纳入 `agent-eval`。
