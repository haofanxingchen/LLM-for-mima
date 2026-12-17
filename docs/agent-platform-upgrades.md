# 智能体平台基础设施升级（借鉴 CipherLab 优秀设计）

> 目标：保留 SymAgent 在密码学知识库、确定性分析引擎、独立复核与实验审计上的优势，同时补齐 CipherLab 在多智能体治理、隔离执行、长任务、全文文献与可信验收上的工程能力。

## 1. 已加入的能力清单

| 能力 | 实现 | 说明 |
| --- | --- | --- |
| 沙箱进程执行 | `src/symagent/sandbox.py` | 环境脱敏、独立进程/进程组、超时/取消、输出截断、工作区路径校验、POSIX `resource` 限制 |
| 异步长计算作业 | `src/symagent/async_compute.py` + `compute_jobs` 表 | SQLite 持久化 `submit/get/list/cancel/wait`、有界并发、超时/取消、启动时清理陈旧任务 |
| 多角色与隔离策略 | `src/symagent/roles.py` + `agent_sessions` 新列 | `lead / coordinator / researcher / steward / clean_room / zero_import`；工具白名单、路径可见性、共享 board |
| 有界活记忆 | `src/symagent/live_memory.py` | `PRIMITIVES / SYMBOLIC_CARDS / GRAVEYARD / ASSUMPTIONS / ACTIVE_LEDGER / CAMPAIGN_SUMMARY / ARCHIVE_LOG` 硬字节预算、clean-room 可见性、增量哈希注入 |
| PDF 全文文献库 | `src/symagent/library.py` + `pdf_documents/pdf_pages/knowledge_cards` 表 | PDF 入库、页文本提取、页级搜索与分页精读、知识卡 pending/approved/rejected 审批与 revision 历史 |
| Pinned Oracle 与复核门 | `src/symagent/oracle.py` + `oracles/` + `configs/challenges/` | oracle 脚本 SHA-256 固定、不可变回执哈希链、独立盲审 `submit_review`、报告归档门禁 |
| Agent Checkpoints | `src/symagent/checkpoints.py` + `agent_checkpoints` 表 | 会话状态快照、最近 64 条/会话、恢复消息/预算/状态 |
| 模型网关容错 | `src/symagent/agent/llm.py`、`config.py` | 瞬时错误重试/指数退避、`Retry-After`、宽松 JSON 提取、`chat_json` 格式修复、脱敏 provider 诊断 |
| 新工具/CLI/Web API | `agent/tools.py`、`cli.py`、`web/app.py` | 20 个新 agent 工具；`live-memory`、`compute-job`、`library`、`challenge`、`checkpoint` CLI；图书馆/作业/挑战/活记忆 API |
| 便携环境体检 | `scripts/verify_portable_env.py` | Python/依赖/目录可写/数据库/oracle 哈希/可选冒烟测试检查，支持 `--json` |

## 2. Agent 工具与 CLI

新增 agent 工具：

- 活记忆：`memory_status`、`read_live_memory`、`write_live_memory`
- 异步计算：`submit_compute_job`、`get_compute_job`、`list_compute_jobs`、`cancel_compute_job`
- 文献：`search_library_paper`、`read_library_paper`、`list_knowledge_cards`、`get_knowledge_card`
- 挑战：`list_challenges`、`verify_oracle`、`submit_review`、`archive_challenge_report`
- 协作：`post_board`、`read_board`、`save_checkpoint`、`list_checkpoints`、`restore_checkpoint`

CLI 示例：

```powershell
symagent live-memory --action status
symagent live-memory --action write --name GRAVEYARD.md --content "- [route] -> lower bound" --mode append
symagent compute-job --action submit --code "print(1+2)" --wait
symagent library --action add --path data/external/papers/simon-linear-fse2016.pdf --title "SIMON linear" --topic SIMON
symagent library --action search --query "linear trail"
symagent library --action card-add --card-key simon-survey --title "SIMON linear" --body "..." --doc 1
symagent library --action card-review --card-key simon-survey --status approved --reviewer alice
symagent challenge --action list
symagent challenge --action verify --challenge-id sbox_compare_3bit --witness "{\"A\":{\"D\":4,\"W\":4},\"B\":{\"D\":4,\"W\":6},\"better\":\"none\"}"
symagent challenge --action review --challenge-id sbox_compare_3bit --witness-file witness.json --reasoning "recomputed"
symagent challenge --action archive --challenge-id sbox_compare_3bit
symagent checkpoint --action list --session 1
symagent llm --diagnose
python scripts/verify_portable_env.py --json
```

Agent 角色参数：

```powershell
symagent agent --goal "..." --role clean_room --worker-name cr-1
symagent agent --goal "..." --role zero_import --worker-name blind-1
symagent agent --goal "..." --role steward --worker-name steward-1
```

## 3. 隔离与边界

- `sandbox.py` 是**进程级隔离**（环境脱敏、独立进程组、超时、取消、输出上限、路径边界、POSIX `resource` 限制），不是容器/虚拟机级强安全边界；对不可信第三方代码应再套容器/VM。
- `clean_room` 只能看到 `PRIMITIVES/GRAVEYARD/ASSUMPTIONS` 与自己 `workers/<name>/` 目录；`zero_import` 首稿阶段只开放 `read_file/write_file/run_python/submit_review/finish`，看不到团队结果。
- `live_memory` 每个文件硬字节上限，超预算默认拒绝；`archive_overflow=true` 才会归档旧内容并保留尾部。
- `library.py` 使用可选依赖 `pypdf`；未安装时会返回清晰错误而不是崩溃。
- Oracle 回执只有在脚本 SHA-256 与 challenge 配置一致且脚本返回 `passed=true` 时才记录为 `passed`；`require_independent_review=true` 的挑战必须完成匹配的独立复核才能归档最终报告。
- 异步计算的 Python 由独立子进程执行，不阻塞工具调用循环；可按 job id 查询/取消；进程重启后陈旧 queued/running 作业可标记恢复。

## 4. 与 CipherLab 的对应关系

| CipherLab 优秀点 | SymAgent 实现 |
| --- | --- |
| 角色/隔离组织 | `roles.py` 角色策略 + 工具白名单 + 路径可见性 + 共享 board |
| 四层活记忆 | `live_memory.py` 7 个有界文件 + 增量哈希注入 + clean-room/zero-import 视图 |
| 同步/异步计算区 | `sandbox.py` 同步执行 + `async_compute.py` / `compute_jobs` 异步持久化作业 |
| PDF 全文与知识卡 | `library.py` 页级提取/检索/精读 + 卡片审批/revision |
| 固定 oracle + 盲审 | `oracle.py` pinned SHA-256 oracle + 回执链 + `independent_reviews` + 归档门禁 |
| 模型网关容错 | `agent/llm.py` 重试/退避/JSON 修复 + `config.provider_diagnostics` |
| 断点与恢复 | `checkpoints.py` 会话快照/恢复 + agent 终态自动 checkpoint |
| 便携环境体检 | `scripts/verify_portable_env.py` |

## 4.1 第二轮补充（CipherLab 技能包 + OpenViking 上下文数据库）

在首轮基础上继续补充：

- `src/symagent/skills.py` + `kb/skills/*/SKILL.md`：7 套过程技能（cryptanalytic-hypothesis / zero-import-verification / knowledge-steward / paradigm-shift / compute-engineering / context-librarian / aes-cryptanalysis），支持 roles、allowed-tools、name/description 校验、content_sha256、逐文件 manifest 与 revision；agent 工具 `list_skills`/`load_skill`；CLI `symagent skills`。
- `library.py` 知识卡扩展：`kind=general/K1/K2/K3`、`depends_on`、`revoke_card` 依赖追踪标记 `needs_recheck`、修订历史保留；文档入库从 PDF 扩展到 Markdown/text/HTML/代码并支持标题/2000 字符分段。
- `src/symagent/context_fs.py`：OpenViking 风格 `symagent://` 统一上下文文件系统，覆盖 ciphers/methods/papers/standards/pdf/cards/experiments、memories/research、skills；每项支持 L0（≤256）/L1（≤4000）/L2 分层读取，目录生成聚合摘要，`find` 目录感知检索并写入 `retrieval_traces`；工具 `context_ls/context_tree/context_read/context_find/context_traces`，CLI `symagent context-fs`，Web API `/api/context/*` 与 `/api/retrieval-traces`。
- `src/symagent/session_memory.py`：`agent-commit` 归档会话 `messages.jsonl/overview.md/abstract.md/memory_diff.json/meta.json/.done`，确定性抽取 experiment/oracle/review/outcome/lesson 到 `research_memory`，重复提交幂等；工具 `commit_session`、CLI `agent-commit`、Web API `/api/agent-sessions/<id>/commit`。
- 详见 `docs/openviking-cipherlab-borrowings.md`。

## 4.2 第三轮补充（AES 可执行攻击、契约与知识库）

- `src/symagent/ciphers/aes.py`：纯 Python reduced-round AES-128（`rounds=1..10`、`final_mixcolumns` 可选）、`expand_key_128`、`invert_key_schedule_128`、`AesReducedCipher`；完整 10 轮匹配 FIPS-197，作为 reduced-round 攻击与复核的参考实现。
- `src/symagent/analysis/aes_integral.py`：经典 3 完整轮积分区分器（1 活跃字节 -> 16 输出字节平衡）与可运行的 4 轮 Square 积分密钥恢复（3 完整轮 + 标准末轮；逐字节末轮密钥平衡过滤 + 反向密钥编排；独立 re-encryption/密钥编排一致性复核；明确 4/10 轮边界，5+ 轮/1-3 轮显式拒绝/规划）。
- `research/pipeline.py`、`cli.py`、`agent/tools.py`：`run_aes_attack_experiment` 打通实验/运行/指标/报告/证据/重放/复现；CLI `symagent aes-attack`；agent 工具 `aes_attack`；`run_experiment(cipher=aes, method=integral, max_rounds=4)` 自动路由；新增第 7 套技能 `aes-cryptanalysis`。
- `capabilities.py` + `contracts.py` + `components.py` + 知识库：AES `integral`/`key-recovery` 由真实 `square-integral` 引擎实现（`scope=reduced-round`）；新增第 10 类契约 `integral-key-recovery`（强制轮数边界/复核并拦截完整 AES 越界声明）；组件检查支持 `table_hex` 后 AES/SM4 S-box 直接算出 DU=4、bias=0.125、nonlinearity=112；KB 增补 AES-192/256 FIPS 向量、Square 来源论文、2 条平台复现基准、方法卡更新。
- 结果与边界详见 `docs/aes-cryptanalysis.md`；实际库记录实验 #124（completed/verified）与重放 #125（reproduction_check 通过），contract-check #124 pass。

## 5. 当前边界与后续

- 暂未实现完整的多进程多模型调度器（lead/coordinator 并发唤醒队列）；当前通过角色会话、共享 board、checkpoint 和异步计算作业提供基础能力。
- 暂未实现 Web 端完整工作流页面；当前提供 REST API，便于后续控制台扩展。
- PDF 知识卡审批目前是 SQLite + CLI/API 流程，尚未做前端审批页。
- 挑战集目前包含 3 个固定挑战（3-bit S-box 比较、toy ARX 碰撞、PRESENT 3 轮不可能差分），后续可继续扩展真实算法 benchmark。
