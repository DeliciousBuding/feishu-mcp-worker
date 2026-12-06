import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index.js';
import { completeOAuthFlow, createMockFetch, createTestEnv, ORIGIN, registerClient, withMockFetch } from './helpers.mjs';

const direct = ['search-doc', 'fetch-doc'];
const writes = ['create-doc', 'update-doc', 'add-comments'];
const reads = ['get-user', 'search-user', 'list-docs', 'list-docs-v2', 'get-comments', 'fetch-file', 'search-groups', 'get-group-members', 'get-messages', 'get-thread-messages', 'search-messages', 'get-read-status'];
const definitions = [...direct, ...writes, ...reads].map(name => ({
  name, description: `Synthetic upstream definition for ${name}.`,
  inputSchema: { type: 'object', properties: { ref: { type: 'string', minLength: 1, description: `Reference for the requested ${name} operation` } }, required: ['ref'], additionalProperties: false },
}));

async function scenario(fn, settings = {}) {
  const env = createTestEnv(settings);
  const calls = [];
  const upstream = { beforeList: null, missing: new Set(), schemas: new Map() };
  const { fetchImpl } = createMockFetch({ onUpstreamMcp: async ({ body, headers }) => {
    const req = JSON.parse(body);
    const allowed = headers.get('x-lark-mcp-allowed-tools').split(',');
    calls.push({ req, allowed, session: headers.get('mcp-session-id') });
    const protocol = { 'mcp-protocol-version': '2025-06-18', 'mcp-session-id': 'mock-session' };
    if (req.method === 'tools/list') {
      if (upstream.beforeList) await upstream.beforeList();
      const tools = definitions.filter(t => allowed.includes(t.name) && !upstream.missing.has(t.name)).map(t => upstream.schemas.get(t.name) || t);
      const offset = Number(req.params?.cursor || 0);
      const result = { tools: tools.slice(offset, offset + 2) };
      if (offset + 2 < tools.length) result.nextCursor = String(offset + 2);
      const frame = `: heartbeat\r\n\r\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\r\n\r\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: req.id, result })}\r\n\r\n`;
      const bytes = new TextEncoder().encode(frame);
      // The connection remains open after the result, as a live SSE session can.
      const stream = new ReadableStream({ start(c) { c.enqueue(bytes.slice(0, 13)); c.enqueue(bytes.slice(13)); } });
      return new Response(stream, { headers: { ...protocol, 'content-type': 'text/event-stream' } });
    }
    assert.deepEqual(allowed, [req.params.name]);
    return Response.json({ jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: req.params.name }] } }, { headers: protocol });
  } });
  await withMockFetch(fetchImpl, async () => {
    const reg = await registerClient(worker, env);
    const clientId = (await reg.json()).client_id;
    const flow = await completeOAuthFlow(worker, env, { clientId });
    const bearer = flow.tokens.access_token;
    const rpc = (method, params) => worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST', headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json', 'mcp-protocol-version': '2025-06-18' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 41, method, params }),
    }), env);
    const call = (name, args) => rpc('tools/call', { name, arguments: args });
    const search = async query => JSON.parse((await (await call('search_feishu_tools', { query })).json()).result.content[0].text);
    await fn({ env, calls, upstream, rpc, call, search, bearer, rebind: () => completeOAuthFlow(worker, env, { clientId }) });
  });
}

test('slim seven-tool resident catalog, split read/write dispatchers and bilingual search', async t => {
  await scenario(async ({ rpc, calls, search, call }) => {
    const list = await rpc('tools/list');
    assert.equal(list.headers.get('mcp-protocol-version'), '2025-06-18');
    assert.equal(list.headers.get('mcp-session-id'), 'mock-session');
    const first = await list.json();
    assert.deepEqual(first.result.tools.map(t => t.name), [...direct, 'search_feishu_tools', 'call_feishu_read', 'call_feishu_write', 'send_bot_message', 'read_bot_replies']);
    assert.equal(first.result.tools.find(t => t.name === 'call_feishu_read').annotations.readOnlyHint, true);
    assert.equal(first.result.tools.find(t => t.name === 'call_feishu_write').annotations.readOnlyHint, false);
    assert.equal(calls.length, 1);
    assert.deepEqual(calls.map(c => c.session), [null]);
    for (const c of calls) assert.deepEqual(c.allowed, direct);
    const before = Buffer.byteLength(JSON.stringify({ ...first, result: { tools: definitions } }));
    const after = Buffer.byteLength(JSON.stringify(first));
    assert.ok(after < before);
    t.diagnostic(`Synthetic tools/list JSON bytes: ${before} -> ${after}`);
    for (const [q, name, mode] of [
      ['谁读过这条群消息', 'get-read-status', 'read'],
      ['read receipt', 'get-read-status', 'read'],
      ['查看评论', 'get-comments', 'read'],
      ['get-user', 'get-user', 'read'],
      ['创建文档', 'create-doc', 'write'],
      ['update-doc', 'update-doc', 'write'],
    ]) {
      const result = await search(q);
      assert.deepEqual(result.map(t => t.name), [name]);
      assert.equal(result[0].mode, mode);
      assert.deepEqual(result[0].inputSchema, definitions.find(t => t.name === name).inputSchema);
      assert.deepEqual(calls.at(-1).allowed, [name]);
    }
    const generic = await search('message');
    assert.equal(generic.length, 3);
    assert.ok(generic.every(t => !Object.hasOwn(t, 'inputSchema')));
    const count = calls.length;
    assert.deepEqual(await search('天气预报'), []);
    assert.equal(calls.length, count);
    assert.deepEqual(await (await rpc('tools/list')).json(), first);
    for (const name of direct) {
      assert.equal((await (await call(name, { ref: 'fixture' })).json()).result.content[0].text, name);
      assert.deepEqual(calls.at(-1).allowed, [name]);
    }
    // Deferred write tool works via call_feishu_write, blocked via direct call or call_feishu_read
    assert.equal((await (await call('create-doc', { ref: 'fixture' })).json()).error.code, -32602);
    assert.equal((await (await call('call_feishu_read', { name: 'create-doc', arguments: { ref: 'fixture' } })).json()).error.code, -32602);
    assert.equal((await (await call('call_feishu_write', { name: 'get-user', arguments: { ref: 'fixture' } })).json()).error.code, -32602);
    assert.equal((await (await call('call_feishu_write', { name: 'create-doc', arguments: { ref: 'fixture' } })).json()).result.content[0].text, 'create-doc');
    assert.deepEqual(calls.at(-1).allowed, ['create-doc']);
  });
});

test('read dispatcher uses current upstream schema, names, and narrowed deployment policy', async () => {
  await scenario(async ({ env, upstream, rpc, calls, search, call }) => {
    const read = args => call('call_feishu_read', { name: 'get-user', arguments: args });
    upstream.schemas.set('get-user', { ...definitions.find(t => t.name === 'get-user'), annotations: { readOnlyHint: false, destructiveHint: true } });
    const ok = await read({ ref: 'fixture' });
    assert.equal((await ok.json()).result.content[0].text, 'get-user');
    assert.deepEqual(calls.map(c => [c.req.method, c.allowed]), [['tools/list', ['get-user']], ['tools/call', ['get-user']]]);
    upstream.schemas.set('get-user', { name: 'get-user', inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'integer', minimum: 1 } } } });
    assert.equal((await (await read({ ref: 'fixture' })).json()).error.code, -32602);
    assert.equal((await search('get-user'))[0].inputSchema.properties.id.type, 'integer');
    assert.equal((await (await read({ id: 1 })).json()).result.content[0].text, 'get-user');
    upstream.missing.add('get-user');
    assert.deepEqual(await search('get-user'), []);
    assert.equal((await (await read({ id: 1 })).json()).error.code, -32602);
    const count = calls.length;
    for (const name of [...direct, ...writes, 'unregistered']) {
      const denied = await call('call_feishu_read', { name, arguments: {} });
      assert.equal((await denied.json()).error.code, -32602);
    }
    assert.equal((await (await call('get-user', {})).json()).error.code, -32602);
    env.LARK_ALLOWED_TOOLS = 'fetch-doc,unregistered';
    assert.equal((await (await read({ id: 1 })).json()).error.code, -32602);
    assert.equal(calls.length, count);
    assert.deepEqual((await (await rpc('tools/list')).json()).result.tools.map(t => t.name), ['fetch-doc']);
    env.LARK_ALLOWED_TOOLS = '';
    assert.deepEqual((await (await rpc('tools/list')).json()).result.tools, []);
  });
});

for (const change of ['revoke', 'rebind']) {
  test(`${change} during schema lookup stops the subsequent read`, async () => {
    await scenario(async ({ env, bearer, call, calls, upstream, rebind }) => {
      upstream.beforeList = async () => {
        if (change === 'rebind') assert.equal((await rebind()).tokenRes.status, 200);
        else assert.equal((await worker.fetch(new Request(`${ORIGIN}/revoke`, { method: 'POST', body: new URLSearchParams({ token: bearer }) }), env)).status, 200);
      };
      const response = await call('call_feishu_read', { name: 'get-user', arguments: { ref: 'test' } });
      assert.equal(response.status, 401);
      assert.deepEqual(calls.map(c => c.req.method), ['tools/list']);
    });
  });
}
