# 飞书 MCP 工具的渐进式加载设计

Worker 已实现稳定目录、双语搜索和间接读写调用。初始化可携带 17 个候选名称；首次列目录只向飞书请求 2 个直接动作的定义。ChatGPT 每回合加载多少参数由客户端决定。

## 一次找文档应当花几步

用户说「找上周的项目周报」，模型应当能直接调用 `search-doc`。只有需要读某份周报时才调用 `fetch-doc`。用户说「看看群里那条消息有没有人读」，则值得多一次工具搜索，换取首轮省去群组、成员、消息、话题和回执的参数说明。初始入口要让模型知道还能找什么。直接入口先按这两条文档工作流选取，后续用真实任务校准频率。[Nielsen Norman Group 的渐进式披露设计](https://www.nngroup.com/articles/progressive-disclosure/) · [Anthropic 的按需上下文检索](https://www.anthropic.com/research/effective-context-engineering-for-ai-agents)

## 谁控制加载

| 接入方式 | 可以控制的行为 |
|---|---|
| 自己组装 Responses API 请求的客户端 | 对提供原生工具的 MCP 服务启用 `tool_search` 和服务级 `defer_loading: true`。模型先看到服务名和能力简介，命中后再加载工具定义，仍按原名执行。服务资格和工具权限由原有授权策略决定。[OpenAI Tool search](https://developers.openai.com/api/docs/guides/tools-tool-search) |
| 本项目的 ChatGPT 自定义连接器 | Worker 控制 `tools/list` 返回的定义。ChatGPT 的工具扫描与刷新有公开说明，已批准的工作区连接器还可能使用固定快照。个人连接器的逐轮加载策略需实测。用稳定的小目录作为服务端可验收的目标。[ChatGPT 自定义 MCP](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) |
| 飞书远程 MCP | `X-Lark-MCP-Allowed-Tools` 同时限定上游可列出和可调用的工具。`tools/list` 提供真实参数定义，`tools/call` 执行。搜索在 Worker 的工具目录内完成，搜索词无须送给飞书。[飞书远程 MCP 接入流程](https://open.feishu.cn/document/mcp_open_tools/developers-call-remote-mcp-server?lang=zh-CN) |

## 单连接器接口

同一授权、配置和上游定义下，客户端每次扫描得到相同顺序、相同内容的目录。默认最多 **7 个入口**。搜索结果作为普通工具结果返回，后续由已登记的入口执行。[MCP 工具发现契约](https://modelcontextprotocol.org/specification/2026-07-28/server/tools)

| 入口 | 何时加载、如何使用 |
|---|---|
| `search-doc`、`fetch-doc` | 直接列出飞书原生定义，覆盖找文档、按链接读文档两条短路径。长文按需读下一段。 |
| `send_bot_message`、`read_bot_replies` | Worker 原生实现，不经飞书 MCP 工具目录，常驻列出。 |
| `search_feishu_tools(query)` | 在简介中列明人员、目录、附件、评论、群组、消息、已读状态，以及创建、编辑文档和添加评论。用中文任务词、英文动作和精确工具名搜索其余只读与写入能力。多个匹配时最多给 3 个名称、一句用途和 `mode`（`read` 或 `write`）；唯一命中或按原名查询时附该工具的真实 `inputSchema`。零命中返回空结果。 |
| `call_feishu_read(name, arguments)` | 只接受已登记的间接只读动作，如 `get-read-status`。按当前权限、显式只读分类和有效参数校验后，用原名执行一次。直接列出的动作无此调用路径。 |
| `call_feishu_write(name, arguments)` | 只接受已登记的写入动作 `create-doc`、`update-doc`、`add-comments`。校验方式与只读执行器相同，但与之分离，便于客户端对写入单独确认。 |

**搜索示例。**「看谁读过这条消息」应命中 `get-read-status`，拿到其当前 schema 后再调用 `call_feishu_read`。「找评论」可以返回「查看文档评论」候选；已写明要发评论的请求搜索后走 `call_feishu_write`。普通搜索只返回工具元数据，不访问聊天记录或文档。17 项规模先用精确名称及少量中英文别名排序，再用固定顺序处理同分；通过验收用例决定是否需要更复杂的检索。[Anthropic Tool Search](https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-search-tool)

**权限与更新。** 只读入口合并后，ChatGPT 的动作开关会对该入口下的全部操作生效。切换前应核对旧连接器逐项禁用的动作，将它们从服务端允许集合排除；需要继续在 ChatGPT 单独管理的动作保留独立身份。Worker 对搜索和执行都取部署白名单、已分类工具与当前飞书可用集合的交集。显式空白名单表示零个业务动作。新工具要先登记用途和读写分类，上游新增 API 不会自动扩大可调用范围。每次执行仍按当前 owner、grant 和 `binding_epoch` 验权，传给飞书的调用白名单只含目标动作。

**参数以飞书为准。** 本地目录维护工具名、用途、别名和读写分类。列目录时，Worker 向飞书请求直接入口的定义。搜索时先在本地按关键词筛选，再向飞书查询匹配名称，只在唯一命中时向客户端返回参数定义。`call_feishu_read` 执行前重新获取目标工具的定义并校验参数，校验通过后才转发调用。[飞书工具与参数契约](https://open.feishu.cn/document/mcp_open_tools/developers-call-remote-mcp-server?lang=zh-CN)

## 实施验收

飞书原生工具的读写提示可能采用保守默认值。间接读取按 Worker 已审定的只读原名、部署白名单和实时上游 schema 三者执行。`create-doc`、`update-doc`、`add-comments` 只能经 `call_feishu_write` 调用。

| 任务或条件 | 可观察结果 |
|---|---|
| 默认配置冷启动，随后搜索「已读」并再次列工具 | 两次目录均只有上述 7 个入口，顺序一致。初始响应不含间接工具 schema，搜索只返回命中项。记录两版初始 `tools/list` 的 UTF-8 字节数。 |
| 「找上周周报」「总结这个文档链接」「看看这条消息谁读了」 | 前两项分别直接选 `search-doc` 与 `fetch-doc`。第三项用中文命中 `get-read-status`，只读调用使用上游返回的参数。已知用户查询仍可经精确名称 `get-user` 走通。 |
| 「只看评论」「给文档加评论」、无关请求 | 查看评论只读；写评论经 `call_feishu_write` 调用 `add-comments`；无关请求不调用飞书业务工具。记录所选动作、额外往返和搜索前三项命中情况。 |
| 收窄或清空白名单、重绑、撤销 grant、上游更新 schema | 搜索和执行均服从新策略。过期授权无法执行已找到的工具。定义变化后可以重新发现。兼容性复核覆盖 JSON、SSE、会话头和协议版本头。 |
| 从现有 17 项连接器切换 | 先在隔离客户端和 ChatGPT 测试连接中刷新并复核动作与参数。真实 UI 验证记录任务成功率、动作确认粒度与调用次数。模型侧 token 仅在客户端提供用量时记录；工具目录字节数单独报告。 |

离线验证覆盖跨页 SSE、同一会话下定向发现、上游 schema 更新、空白名单，以及发现过程中重绑或吊销后终止调用。合成 17 项目录与 7 项目录的 JSON 分别为 4,942 和 3,417 字节。

真实 ChatGPT 连接器在原账户重新授权、刷新后列出过早期形态的 7 个入口（2 个直接动作、3 个写动作、2 个发现入口）。在新会话中，`search-doc` 直接命中文档；精确搜索 `get-user` 后，`call_feishu_read` 也成功查询了当前用户。写入动作下沉到 `call_feishu_write`、并加入两个机器人原生入口后的目录只完成离线验证，真实客户端刷新后的验收待补。客户端每轮消耗的 token 和真实目录的字节数尚无测量数据。
