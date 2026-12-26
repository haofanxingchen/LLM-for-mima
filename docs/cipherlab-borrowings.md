# 参考 CipherLab 的平台升级说明（2026-12-24）

> 对比对象：`cipher-lab-portable-20261222`（多智能体密码安全分析平台）。
> 升级目标：保留 SymAgent 原有的知识库 / 求解器 / 证据链优势，补齐其在**多角色协作、有界活记忆、全文文献库、异步长程计算、技能包、韧性护栏、蒸馏语料**方面的短板。

## 1. 一眼看懂：CipherLab 强在哪、本次补了什么

| 能力域 | CipherLab 的做法 | SymAgent 之前 | 本次落地（SymAgent） | 入口 |
| --- | --- | --- | --- | --- |
| 多角色组织 | `@lead/@coordinator/研究员/@steward/clean_room/zero_import`，按角色裁剪上下文与权限 | 单循环 agent（`agent/loop.py`），所有工具对所有会话开放 | 8 个角色 + 工具白名单硬拦截 + 隔离模式（`standard/clean_room/zero_import`）+ 团队顺序编排与黑板 | `roles.py`、`team.py`、`symagent roles/team/team-resume` |
| 有界活记忆 | 6 个 Markdown 记忆文件（4K/8K/3K/2.5K/4K/4K）+ 无上限冷归档，写入即校验字节上限 | 只有 SQLite `research_memory` 检索层，无共享文件记忆与硬预算 | `living_memory.py`：同构 7 个文件 + 硬字节上限 + 归档/重置 + 从研究记忆/负结果/假设自动同步 + 按隔离模式过滤注入 | `symagent living-memory [--sync/--append/--archive]`；工具 `living_memory_read/append` |
| 文献原文库 | 内容寻址 PDF 归档、分页抽取、版本化人工审核知识卡、受控分页阅读 | 只有论文元数据/摘要，无 PDF 全文与卡片工作流 | `library.py`：PDF/TXT/MD 内容寻址归档 + PyMuPDF/pypdf 分页抽取 + 页面检索 + 待审/批准/拒绝/撤回知识卡（版本化）+ FTS 索引 | `symagent library-add/search/read/card-add/card-review/cards`；Web `/library` |
| 异步长程计算 | 独立进程组跑 SAT/C++/Python，RSS/超时看护，`outputs/` 产物接力与唤醒 | 只有同步 `run_python`（超时阻塞对话） | `async_compute.py` + `compute_worker.py`：独立作业目录、后台 detached worker、超时杀进程树、stdout/stderr/result.json/outputs 收集、并发上限、指纹去重、取消/等待 | `symagent compute-submit/list/show/wait/cancel`；工具 `submit_compute_job/get_compute_job/list_compute_jobs/cancel_compute_job` |
| 技能包 | 6 套 `SKILL.md`，按角色注入/按需加载 | 系统提示词硬编码，无技能层 | `skills.py` + `kb/skills/` 7 套技能（含蒸馏选材），角色自动绑定，`load_skill` 按需读全文 | `symagent skills/skill-show`；工具 `load_skill` |
| 模型韧性 | 三层错误分类、退避重试、结构化重试、墙钟透传 | 单次请求，异常即结束；仅有 token/时间预算 | LLM 瞬时错误（连接/429/5xx）指数退避重试；墙钟 deadline 透传到工具并截断 `run_python`/异步作业超时；重复调用与只读振荡拦截 | `agent/llm.py`、`agent/loop.py` |
| 断点恢复 | `checkpoints.py` + 二次签名恢复 + 预算追加 | agent 会话可恢复，但 campaign/团队无步骤级检查点 | `team_runs` 表保存每步状态+会话，`team-resume` 从未完成步骤继续；`blackboard.md` 作为交接黑板 | `symagent team/team-runs/team-show/team-resume` |
| 蒸馏语料 | （CipherLab 无；SymAgent 为下一步论文蒸馏新增） | 无 | `distill.py`：A–K 均衡 + 证据强度选材 + 导出 `papers/tasks/verification_refs/dataset_card/manifest` | `symagent distill-select/distill-export`；Web `/distill` |

## 2. 角色与隔离边界（`roles.py`）

| 角色 | 隔离模式 | 可读活记忆 | 默认技能 | 典型工具边界 |
| --- | --- | --- | --- | --- |
| `lead` 研究主任 | standard | 全部（不含冷归档） | 全部 5 个 | 全部工具，负责拆解/裁决/汇总 |
| `scout` 文献侦察 | standard | 全部 | literature-scout, distillation-curation | 只读检索/全文库/候选写入，**不能**跑实验 |
| `theorist` 理论建模 | standard | 全部 | cryptanalytic-hypothesis | 可跑小规模搜索与建计划，侧重假设与计划 |
| `experimenter` 实验工程 | standard | 全部 | compute-engineering, cryptanalytic-hypothesis | 实验/异步作业/计划执行/证据 |
| `verifier` 独立核查 | **clean_room** | 仅 PRIMITIVES/GRAVEYARD/ASSUMPTIONS | zero-import-verification | **看不到** `get_research_context`、实验结论与知识卡；独立复算+统计复核 |
| `steward` 知识整理 | standard | 全部 | knowledge-steward, distillation-curation | 写活记忆/建知识卡（pending） |
| `critic` 审稿批评 | standard | 全部 | cryptanalytic-hypothesis, zero-import-verification | 只读实验/证据/契约，提出降级/补证；**不能**跑代码 |
| `clean_room` 范式反转 | **clean_room** | 仅 PRIMITIVES/GRAVEYARD/ASSUMPTIONS | paradigm-shift | 只能小探针与提假设 |

- 工具白名单在 `execute_tool` 入口硬校验（`finish`/`load_skill` 始终允许），不依赖提示词自律；
- `zero_import` 隔离只可见 `PRIMITIVES.md`，`clean_room` 额外可见 `GRAVEYARD.md`/`ASSUMPTIONS.md`，**看不到** `SYMBOLIC_CARDS.md`、`ACTIVE_LEDGER.md`、`CAMPAIGN_SUMMARY.md`；
- 隔离角色对活记忆只读，不能写入，避免污染独立核查。

## 3. 有界活记忆（`living_memory.py`）

| 文件（`data/memory/`） | 硬上限 | 可见范围 | 内容 |
| --- | ---: | --- | --- |
| `PRIMITIVES.md` | 4096 B | standard + clean_room + zero_import | 与表示无关的原语事实、测试向量、可复用入口 |
| `SYMBOLIC_CARDS.md` | 8192 B | standard | K1 引理 / K2 结构技巧 / K3 已验证实例 / Revoked 区 |
| `GRAVEYARD.md` | 3072 B | standard + clean_room | `[方法+假设] -> 验证下界 (#来源)` 一行一条 |
| `ASSUMPTIONS.md` | 2560 B | standard + clean_room | 3–8 条共享未证伪假设（clean_room 反转靶点） |
| `ACTIVE_LEDGER.md` | 4096 B | standard | 主线存在性 vs 构造求解瓶颈 |
| `CAMPAIGN_SUMMARY.md` | 4096 B | standard | 里程碑与证据回执 |
| `ARCHIVE_LOG.md` | 无上限 | 不自动注入 | 冷归档，被替换细节 |

- 写入前检查 UTF-8 字节数，超限抛出可操作错误（列出最占空间的行、要求先归档）；
- `symagent living-memory --sync` 从三类来源幂等同步：
  1. `kb/exploration/negative-results.yaml`（平台真实负结果，9 条）+ `research_memory` 的 active `lesson` → `GRAVEYARD`；
  2. active `result` → `SYMBOLIC_CARDS` 的 K3；
  3. `kb/exploration/hypotheses.yaml` → `ASSUMPTIONS`；实验/证据/记忆计数快照 → `CAMPAIGN_SUMMARY`；
  4. 预算不足时**不崩溃**，在返回 JSON 的 `skipped_over_budget` 中报告并停止继续写入该层；
- 每次 `team` 运行开始前自动同步，`steward` 步骤结束后再同步一次；
- 活记忆按隔离模式渲染进角色系统提示词（详见 `docs/living-memory.md`）。

## 4. 异步计算与护栏

- 作业状态：`queued → running → completed / failed / timeout / cancelled`；`recover_stale()` 会把 worker 已消失的作业标为失败；
- 并发上限默认 2；相同 `code+args` 的活跃作业指纹去重；单作业超时上限 7200s；
- 作业环境使用 `sandbox_env()`（剥离 KEY/TOKEN/SECRET 等变量），并注入 `SYMAGENT_JOB_DIR`、`SYMAGENT_OUTPUT_DIR`、`SYMAGENT_DB`；
- Agent 调用 `submit_compute_job` 时，超时会按剩余墙钟自动截断；剩余 < 10s 直接拒绝提交；
- Loop 护栏：同一工具+参数连续第 3 次拦截；只读工具 `A→B→A→B` 2-周期振荡拦截；事件写入 `events(role='agent_loop_guard')`；
- 提示词/工具 schema 层面强调“不要重复提交/不要空转”。

## 5. 没有照搬的部分（及原因）

| CipherLab 能力 | 本次处理 | 说明 |
| --- | --- | --- |
| Gemini/AGY CLI、Codex/GPT 网关、混合模型池 | 未接 | SymAgent 继续走 OpenAI-compatible（DeepSeek 已通）；LLMClient 现在有退避重试，可后续通过 provider profile 扩展 |
| 远端 Slurm 集群 (`remote_async.py`) | 未接 | 本地异步计算已落地；集群后端需要目标环境 SSH/Slurm，属于后续可选扩展 |
| seccomp / RLIMIT / cgroup 沙箱 | 未接 | Windows 不兼容；当前以独立目录 + 环境净化 + 超时/进程树终止为边界，文档中如实说明 |
| Web 串行任务队列 / Web 派发 | 未接 | SymAgent 团队运行以 CLI/会话为中心，Web 目前提供只读浏览（/team、/library、/living-memory、/distill） |
| 多智能体并发调度（ThreadPool + 锁） | 简化 | 团队为**顺序**角色流水线（上一角色 `finish` 后进入下一角色），单步有独立预算与检查点，避免并发写库冲突 |
| 范式反转/独立盲审的形式化隔离 | 部分借鉴 | 通过 `clean_room`/`zero_import` 活记忆过滤与工具白名单实现；没有独立容器与不可变首稿提交协议 |

## 6. 新增测试（本次）

| 文件 | 覆盖 |
| --- | --- |
| `tests/test_living_memory.py` | 追加去重、字节上限、归档、隔离可见性、同步幂等与预算安全 |
| `tests/test_library.py` | PDF 分页抽取、去重、页面检索/阅读、知识卡 pending→approved→withdrawn、版本化 |
| `tests/test_async_compute.py` | 提交/等待/产物读取、并发上限、指纹去重、取消、失败与超时 |
| `tests/test_skills_roles.py` | 技能加载、角色绑定、工具白名单、隔离提示词 |
| `tests/test_loop_guard_and_tools.py` | 连续重复调用拦截、角色工具拒绝、隔离活记忆只读、deadline 退出 |
| `tests/test_team.py` | 团队流水线、检查点、黑板、失败暂停与恢复、无 LLM 提示 |
| `tests/test_distill.py` | A–K 均衡选材、证据等级评分、导出文件与 manifest sha256 |
| `tests/test_upgrade_web.py` | 新页面/API/CLI 子命令存在 |
