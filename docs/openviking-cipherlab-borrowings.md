# CipherLab 剩余经验与 OpenViking 借鉴笔记（2026-12-17）

## 一、CipherLab 还有哪些值得借鉴

在前一轮已吸收沙箱、异步计算、多角色隔离、有界活记忆、PDF 知识卡、pinned oracle、复核门、checkpoint、模型网关容错之后，继续检查其源码与技能包，剩余值得借鉴的点：

1. **角色化过程技能（SKILL.md playbook）**
   - `compute-engineering`：KAT/debug 先行、针对 primitive/算法/执行 envelope 做共同适配、诚实端到端复杂度反馈；
   - `knowledge-steward`：K1/K2/K3 卡片格式、拼接互补发现、依赖追踪撤销（revoked → 依赖卡 needs_recheck）、GRAVEYARD/ASSUMPTIONS/PRIMITIVES 分层；
   - `paradigm-shift`：clean-room 中区分硬规格与隐含建模假设，反转一个假设并给出廉价可证伪探针；
   - `zero-import-verification`：盲审首稿前不读团队结论，只提交一次可核验结论；
   - `campaign-overview`：把计划/任务/验证状态分开维护。
   - **已加入**：`kb/skills/*/SKILL.md` + `src/symagent/skills.py`（frontmatter、roles、allowed-tools、revision/content_sha256、integrity manifest）+ `list_skills/load_skill` 工具 + `symagent skills` CLI + prompt 按角色注入技能列表。

2. **K1/K2/K3 卡片与依赖追踪撤销**
   - CipherLab 要求被推翻的上游卡不能静默删除，要标记 revoked，并把依赖它的卡标记 needs_recheck；同时把失败路线写入 GRAVEYARD，保持 PRIMITIVES 纯净。
   - **已加入**：`knowledge_cards` 增加 `kind`（general/K1/K2/K3）与 `depends_on`；`library.revoke_card` 进行依赖传播标记；`review_card` 支持 rejected/needs_recheck/revoked；`get_card` 返回修订历史与依赖；CLI `library --action card-add --kind --depends-on`、`card-review --status revoked`；`revoke_knowledge_card` agent 工具（steward 可用）。

3. **技能 allowed-tools 与角色校验**
   - CipherLab skills 有 roles，OpenViking SKILL.md 有 `allowed-tools` / 元数据 / 完整性 manifest。
   - **已加入**：skills 解析 `roles` 与 `allowed-tools`，按角色过滤 `list_skills/find_skills`；`load_skill` 校验 role_allowed；`validate_skill_text(strict)` 检查命名、描述、body 行数；`integrity_manifest` 生成逐文件 SHA-256 与 revision。

4. **CipherLab 其余可继续参考但暂未全部实现**
   - Web 自然语言派发的离线草案校验/确认（`web_draft.py`）与 HMAC 二次确认恢复；
   - 多模型混合池（Gemini/Codex CLI 登录态）与流式 SSE 推理/配额暂停；
   - 模型/任务预算耗尽时自动 wrapup 与多阶段 curriculum 预算闸门；
   - 角色并发唤醒队列的完整多进程调度器。

## 二、OpenViking 值得借鉴的核心理念

OpenViking 是火山引擎开源的“AI Agent 上下文数据库”，核心不是普通向量库，而是：

### 1. 文件系统范式的统一上下文

- 一切上下文统一为 `viking://` 路径下的资源（resources）、记忆（memories）、技能（skills）与规则（rules）；
- Agent 用 `ls / tree / read / find` 确定性浏览和定位，而不是只依赖黑盒向量检索；
- 每条上下文可追溯路径、来源和版本，人可以像网盘一样管理。

**映射到 SymAgent**：新增 `src/symagent/context_fs.py`，使用 `symagent://` URI：
- `symagent://resources/ciphers/<slug>`、`methods/<slug>`、`papers/<slug>`、`standards/<slug>`、`pdf/<id>`、`cards/<key>`、`experiments/<id>`
- `symagent://memories/research/<id>`
- `symagent://skills/<name>`
- 支持 `list_dir` / `tree` / `stat` / `abstract` / `overview` / `read(level=0/1/2)` / `find(target_uri, level)`。

### 2. L0 / L1 / L2 分层加载

- **L0 Abstract**（≤256 字符）：一句话判断相关性；
- **L1 Overview**（≤4000 字符）：概览/导航，用于规划；
- **L2 Detail**：原文/完整详情，按需读取；
- 目录也有 L0/L1 摘要，由子条目聚合生成；检索先找目录方向再往下钻，降低 token 消耗；
- 附带 freshness / manually-maintained 语义，避免摘要覆盖人工维护内容。

**已加入**：
- `context_fs` 为所有资源/记忆/技能条目即时生成 L0（≤256）与 L1（≤4000）与 L2 详情；
- 目录条目也有 L0/L1 摘要和子项导航；
- `context_read(level=0/1/2)` 按需加载；`context_find` 做目录感知的粗略范围定位 + 条目打分；
- 对 PDF 支持 `page_start/page_end` 分页精读，对卡片/方法/密码/实验返回结构化 L2。

### 3. 可观察的检索轨迹

- 每次检索保留目录浏览与结果路径、层级、得分，便于调试“Agent 读到了什么、为什么读到”。

**已加入**：`retrieval_traces` 表；`context_fs.find(..., record_trace=True)` 记录 query、target_uri、level、结果 URI/层级/分数；CLI `context-fs --action traces`；Web API `/api/retrieval-traces`。

### 4. Session Commit + 自动记忆抽取 + memory_diff 审计

- 会话不是只存原消息，而是在边界 `commit`：
  - 归档到 `history/archive_NNN/messages.jsonl`；
  - 生成结构化摘要/overview；
  - 抽取长期记忆（profile/preferences/entities/events/trajectories/experiences 等）；
  - 写 `memory_diff.json`（adds/updates/deletes/skipped）与 `.done` 完成标记；
  - 失败可依据持久化归档恢复/重试。

**已加入**：`src/symagent/session_memory.py`：
- `commit_session` 将 agent session 归档到 `<db_dir>/sessions/session-<id>/archive_NNN/`：
  `messages.jsonl`、`overview.md`、`abstract.md`、`memory_diff.json`、`meta.json`、`.done`；
- 确定性抽取 `finish` 结果、`run_experiment` 结果、`verify_oracle` 回执、`submit_review` 通过记录、compute 失败教训到 `research_memory`（`source_kind=agent_session`）；
- 重复提交按 `(kind, source_kind, source_id)` 幂等跳过，并在 memory_diff 的 `skipped_operations` 记录原因；
- CLI `symagent agent-commit <session>`、Web API `/api/agent-sessions/<id>/commit`、agent 工具 `commit_session`。

### 5. Skill 包的规范化与完整性

- SKILL.md YAML frontmatter：name/description/allowed-tools/tags/metadata/roles；
- 包可带附件，计算 revision（路径/大小/哈希 manifest）、content_sha256、历史审计；
- 消费者/Harness 负责实际工具激活与权限执行。

**已加入**：
- `skills.py` 支持 `SKILL.md` 解析、校验（name 格式、description 长度、body 行数）、frontmatter `allowed-tools`/`roles`/`tags`；
- `integrity_manifest` 生成文件清单、单文件 SHA-256、包 revision，限制 512 条目/16MiB 单文件/64MiB 总量；
- 角色技能包（原 6 套；后续新增 AES 攻击技能 `aes-cryptanalysis`，当前共 7 套）+ `load_skill` 工具 + CLI/Web API。

### 6. 多格式解析与文档切分

- OpenViking 支持 Markdown/TXT/PDF/HTML/代码等格式；Markdown 按标题与字符上限切分（默认 2000 字符），保留表格行；代码可做 skeleton 提取；
- 解析与语义摘要解耦，入库后异步生成摘要与索引。

**已加入**：
- `library.ingest_document` 支持 PDF、Markdown、text、HTML、常见代码/JSON/YAML；
- Markdown 按标题与 ≤2000 字符切分；HTML 用 BeautifulSoup 提取文本后切分；
- `library.ingest_pdf` 保留兼容别名。

### 7. 其他可继续借鉴的 OpenViking 高级能力

以下能力已评估，当前先记录为后续方向：

- **Context Compilation / `ov compile`**：用技能把来源文档/会话编译为 Wiki、知识图谱、日报、记忆整合（我们已有 `memory-sync`、`kb-report`、`experiments-summary`，后续可统一成 `symagent compile --skill ...`）；
- **Memory Consolidation**：对记忆去重/合并/拆分/压缩（当前 `memory-sync` + live_memory 归档是简化版）；
- **Path Locks + 持久队列崩溃恢复**：OpenViking 对文件/目录写用 EXACT/TREE lock、`coalesce_version` 防止旧摘要覆盖新摘要；我们目前依赖 SQLite 事务 + 异步计算 job 持久化，后续可补文件级锁；
- **细粒度 ACL**：按目录/文件授予 read/write/manage 且支持 inherit/restricted；我们已有角色路径隔离与 PDF/卡片审批，后续可加 per-user/team ACL 表；
- **Multi-tenant / 加密 / Snapshots / OVPack 导入导出**：面向多用户/团队部署；
- **Rules (Beta)**：可执行持久强制规则；可与我们 `contracts.py` 声明契约整合；
- **Web Studio / Filesystem 终端 / MCP Live Context API**：交互式浏览与实时上下文接入。

## 三、结论

- CipherLab 在工程与多智能体运行治理上已经借鉴得较充分，剩余主要是技能包与卡片依赖撤销，这两项已补齐。
- OpenViking 最值得借鉴的是**“文件系统化上下文 + L0/L1/L2 分层 + 目录感知检索 + 检索轨迹 + session commit 记忆抽取 + 规范 Skill 包”**；这些核心思想均已落入 SymAgent 的 `context_fs.py`、`session_memory.py`、`skills.py` 与 `library.py`，同时保留 SymAgent 的密码学确定性分析/实验证据体系作为差异化核心。
