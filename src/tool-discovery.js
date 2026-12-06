import { Validator } from '@cfworker/json-schema';

const direct = ['search-doc', 'fetch-doc'];
// The deployed policy can only narrow these reviewed actions. Keep upstream schemas authoritative.
const writes = [
  ['create-doc', '创建新的飞书云文档', ['创建文档', '新建文档', '写文档', 'create doc', 'new document', 'create-doc']],
  ['update-doc', '更新或编辑已有飞书云文档内容', ['编辑文档', '更新文档', '修改文档', '写入文档', 'update doc', 'edit document', 'update-doc']],
  ['add-comments', '给飞书云文档添加评论或批注', ['添加评论', '发评论', '写评论', '批注', 'add comment', 'add-comments']],
];
const reads = [
  ['get-user', '按 ID 查用户或查看本人信息', ['本人', '我是谁', '用户信息', '个人信息', 'profile', 'user', 'identity']],
  ['search-user', '按姓名、邮箱搜索同事', ['人员', '用户', '联系人', '同事', '姓名', '邮箱', 'people', 'contact', 'user']],
  ['list-docs', '列出知识库节点下的文档', ['目录', '列文档', '知识库', '文件夹', 'folder', 'list documents']],
  ['list-docs-v2', '浏览云空间文档目录（v2）', ['目录', '列文档', '云空间', '文件夹', 'folder', 'list documents']],
  ['get-comments', '查看文档评论', ['评论', '批注', '反馈', 'comment']],
  ['fetch-file', '读取文档附件或图片', ['附件', '图片', '下载', 'attachment', 'image', 'file']],
  ['search-groups', '按关键词查找群组', ['群组', '群聊', '找群', 'group', 'chat']],
  ['get-group-members', '查看群成员', ['群成员', '群里有谁', '群组', 'member', 'group']],
  ['get-messages', '按会话读取聊天记录', ['聊天记录', '群消息', '消息', '会话', 'history', 'message']],
  ['get-thread-messages', '读取话题下的回复', ['话题', '回复', '消息', 'thread', 'reply', 'message']],
  ['search-messages', '按关键词搜索消息', ['搜消息', '搜索消息', '聊天记录', '消息', 'search messages', 'message']],
  ['get-read-status', '查询消息已读状态和回执', ['已读', '读过', '谁读', '谁看了', '谁读了', '回执', '谁看过', 'read receipt', 'read status']],
];
const readNames = reads.map(([name]) => name);
const writeNames = writes.map(([name]) => name);
const known = [...direct, ...writeNames, ...readNames];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const searchName = 'search_feishu_tools';
const callReadName = 'call_feishu_read';
const callWriteName = 'call_feishu_write';
const readHints = { readOnlyHint: true, destructiveHint: false, openWorldHint: false };
const writeHints = { readOnlyHint: false, destructiveHint: false, openWorldHint: false };

const searchHelper = {
  name: searchName,
  description: '查找按需加载的飞书工具：只读（人员、目录、附件、评论、群组、消息、已读回执）与写入（创建/编辑文档、添加评论）。输入中文任务、英文关键词或精确工具名获取参数 schema，再按 mode 调用 call_feishu_read 或 call_feishu_write。',
  inputSchema: { type: 'object', properties: { query: { type: 'string', minLength: 1, maxLength: 256 } }, required: ['query'], additionalProperties: false },
  annotations: readHints,
};
const callReadHelper = {
  name: callReadName,
  description: '按 search_feishu_tools 返回的工具名和 inputSchema 执行一次飞书只读操作（mode=read）。',
  inputSchema: { type: 'object', properties: { name: { type: 'string' }, arguments: { type: 'object' } }, required: ['name', 'arguments'], additionalProperties: false },
  annotations: readHints,
};
const callWriteHelper = {
  name: callWriteName,
  description: '按 search_feishu_tools 返回的工具名和 inputSchema 执行一次飞书写入操作（mode=write，如 create-doc、update-doc、add-comments）。',
  inputSchema: { type: 'object', properties: { name: { type: 'string' }, arguments: { type: 'object' } }, required: ['name', 'arguments'], additionalProperties: false },
  annotations: writeHints,
};

export function allowedTools(setting) {
  if (setting === undefined) return known;
  const enabled = new Set(String(setting).split(',').map(name => name.trim()));
  return known.filter(name => enabled.has(name));
}

function matches(query, allowed) {
  const q = query.trim().toLowerCase();
  const catalog = [
    ...writes.map(entry => ({ entry, mode: 'write' })),
    ...reads.map(entry => ({ entry, mode: 'read' })),
  ];
  const exact = catalog.find(({ entry: [name] }) => name === q);
  if (exact) return allowed.includes(exact.entry[0]) ? [exact.entry[0]] : [];
  const ranked = [];
  for (const { entry: [name, , words] } of catalog) {
    if (!allowed.includes(name)) continue;
    const score = Math.max(0, ...words.filter(word => q.includes(word)).map(word => word.length));
    if (score) ranked.push({ name, score });
  }
  ranked.sort((a, b) => b.score - a.score);
  // A specific intent such as 已读 should win over a generic mention of 消息.
  if (ranked.some(row => row.name === 'get-read-status')) return ['get-read-status'];
  return ranked.map(row => row.name);
}

class CatalogError extends Error {}
const maxBytes = 1024 * 1024;

// Feishu may keep an SSE response open after the matching JSON-RPC result. Stop on that event.
async function listMessage(response, id) {
  const sse = response.headers.get('content-type')?.includes('text/event-stream');
  const reader = response.body?.getReader();
  if (!reader) throw new CatalogError();
  const decoder = new TextDecoder();
  let text = '', size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      size += value?.byteLength || 0;
      if (size > maxBytes) throw new CatalogError();
      text += decoder.decode(value, { stream: !done });
      if (sse) {
        let frame;
        while ((frame = /\r?\n\r?\n/.exec(text))) {
          const data = text.slice(0, frame.index).split(/\r?\n/).filter(line => line.startsWith('data:')).map(line => line.slice(5).replace(/^ /, '')).join('\n');
          text = text.slice(frame.index + frame[0].length);
          if (data) {
            const message = JSON.parse(data);
            if (message.id === id) return message;
          }
        }
      }
      if (done) break;
    }
    if (!sse) {
      const message = JSON.parse(text);
      if (message.id === id) return message;
    }
    throw new CatalogError();
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// `send` performs the normal bearer/epoch check and forwards only the supplied allowlist.
export async function routeTools(rpc, allowed, send, checkAccess, version, localTools = null) {
  const { id, method, params } = rpc;
  const responseHeaders = new Headers({ 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
  function reply(payload, status = 200) {
    return Response.json({ jsonrpc: '2.0', id: id ?? null, ...payload }, { status, headers: responseHeaders });
  }
  function invalid(message) { return reply({ error: { code: -32602, message } }); }
  const complete = version === '2026-07-28' ? { resultType: 'complete' } : {};
  const localDefs = Array.isArray(localTools?.defs) ? localTools.defs : [];
  const localNames = new Set(localDefs.map(t => t.name));

  async function discover(names) {
    const found = new Map();
    if (!names.length) return found;
    let cursor;
    const cursors = new Set();
    do {
      const listParams = cursor ? { cursor } : {};
      if (params?._meta) listParams._meta = params._meta;
      const upstream = await send({ jsonrpc: '2.0', id, method: 'tools/list', params: listParams }, names, true);
      if (!upstream.ok) throw upstream;
      for (const header of ['mcp-session-id', 'mcp-protocol-version']) {
        if (upstream.headers.has(header)) responseHeaders.set(header, upstream.headers.get(header));
      }
      const message = await listMessage(upstream, id);
      if (!Array.isArray(message.result?.tools)) throw new CatalogError();
      for (const tool of message.result.tools) {
        if (!names.includes(tool?.name) || !object(tool.inputSchema)) continue;
        found.set(tool.name, tool);
      }
      cursor = message.result.nextCursor;
      if (cursor !== undefined && (typeof cursor !== 'string' || !cursor || cursors.has(cursor) || cursors.size >= 32)) throw new CatalogError();
      cursors.add(cursor);
    } while (cursor && found.size < names.length);
    return found;
  }

  try {
    const indirectReads = readNames.filter(name => allowed.includes(name));
    const indirectWrites = writeNames.filter(name => allowed.includes(name));
    const indirectAll = [...indirectWrites, ...indirectReads];

    if (method === 'tools/list') {
      if (params?.cursor != null) return invalid('This catalog has a single page.');
      const names = direct.filter(name => allowed.includes(name));
      const found = await discover(names);
      const tools = names.filter(name => found.has(name)).map(name => found.get(name));
      if (indirectAll.length) tools.push(searchHelper);
      if (indirectReads.length) tools.push(callReadHelper);
      if (indirectWrites.length) tools.push(callWriteHelper);
      if (localDefs.length) tools.push(...localDefs);
      await checkAccess();
      return reply({ result: { ...complete, tools } });
    }

    const name = params?.name;
    if (localNames.has(name) && typeof localTools?.call === 'function') {
      await checkAccess();
      try {
        const out = await localTools.call(name, params?.arguments || {});
        if (out?.invalid) return invalid(out.invalid);
        return reply({ result: { ...complete, content: [{ type: 'text', text: JSON.stringify(out?.result ?? {}) }] } });
      } catch (err) {
        return reply({
          result: {
            ...complete,
            isError: true,
            content: [{ type: 'text', text: err instanceof Error ? err.message : 'Bot tool execution failed.' }],
          },
        });
      }
    }
    if (direct.includes(name) && allowed.includes(name)) return await send(rpc, [name]);

    const args = params?.arguments;
    if (name === searchName) {
      if (!indirectAll.length) return invalid('Unknown or disabled tool.');
      if (!object(args) || Object.keys(args).length !== 1 || typeof args.query !== 'string' || !args.query.trim() || args.query.length > 256) return invalid('A query of 1 to 256 characters is required.');
      const ranked = matches(args.query, indirectAll);
      const found = await discover(ranked);
      const results = ranked.filter(key => found.has(key)).slice(0, 3).map(key => {
        const isWrite = writeNames.includes(key);
        const desc = (isWrite ? writes : reads).find(([n]) => n === key)[1];
        return { name: key, mode: isWrite ? 'write' : 'read', description: desc };
      });
      if (results.length === 1) results[0].inputSchema = found.get(results[0].name).inputSchema;
      await checkAccess();
      return reply({ result: { ...complete, content: [{ type: 'text', text: JSON.stringify(results) }] } });
    }

    if (name === callReadName || name === callWriteName) {
      const pool = name === callWriteName ? indirectWrites : indirectReads;
      const label = name === callWriteName ? 'write' : 'read';
      if (!pool.length) return invalid('Unknown or disabled tool.');
      if (!object(args) || Object.keys(args).length !== 2 || !pool.includes(args.name) || !object(args.arguments)) {
        return invalid(`Expected an enabled ${label} tool name and its arguments object.`);
      }
      const tool = (await discover([args.name])).get(args.name);
      if (!tool) return invalid(`${label} tool unavailable. Search again.`);
      const draft = tool.inputSchema.$schema?.match(/draft[-/](04|07|2019-09|2020-12)\//)?.[1];
      if (!new Validator(tool.inputSchema, ({ '04': '4', '07': '7' })[draft] || draft).validate(args.arguments).valid) {
        return invalid('Arguments do not match the current tool definition. Search again.');
      }
      return await send({ ...rpc, params: { ...params, name: args.name, arguments: args.arguments } }, [args.name]);
    }

    return invalid('Unknown or disabled tool.');
  } catch (error) {
    if (error instanceof Response) return error;
    return reply({ error: { code: -32002, message: 'Feishu tool catalog unavailable.' } }, 502);
  }
}
