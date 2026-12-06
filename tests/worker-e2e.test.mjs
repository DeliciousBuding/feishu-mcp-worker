import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index.js';
import {
  CHATGPT_REDIRECT,
  ORIGIN,
  completeOAuthFlow,
  createMockFetch,
  createTestEnv,
  makeVerifier,
  registerClient,
  withMockFetch,
} from './helpers.mjs';

test('E2E: discovery metadata, OAuth 2.1 flow, streaming SSE pass-through, and mcp-session-id forwarding', async () => {
  const env = createTestEnv();

  // 1. Metadata & healthz
  const health = await worker.fetch(new Request(`${ORIGIN}/healthz`), env);
  assert.equal(health.status, 200);
  assert.equal((await health.json()).ok, true);

  for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`), env);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const prm = await res.json();
    assert.equal(prm.resource, `${ORIGIN}/mcp`);
    assert.deepEqual(prm.authorization_servers, [ORIGIN]);
    assert.deepEqual(prm.bearer_methods_supported, ['header']);
    assert.equal(prm.resource_name, 'Feishu MCP gateway');
    for (const s of ['offline_access', 'docs:doc', 'docx:document', 'docx:document:readonly', 'search:docs:read', 'drive:drive:readonly', 'im:chat:readonly', 'im:message:readonly']) {
      assert.ok(prm.scopes_supported.includes(s), `missing scope ${s}`);
    }
  }

  const asMeta = await worker.fetch(new Request(`${ORIGIN}/.well-known/oauth-authorization-server`), env);
  assert.equal(asMeta.status, 200);
  const metaJson = await asMeta.json();
  assert.equal(metaJson.issuer, ORIGIN);
  assert.equal(metaJson.authorization_endpoint, `${ORIGIN}/authorize`);
  assert.equal(metaJson.token_endpoint, `${ORIGIN}/token`);
  assert.equal(metaJson.registration_endpoint, `${ORIGIN}/register`);
  assert.equal(metaJson.revocation_endpoint, `${ORIGIN}/revoke`);
  assert.deepEqual(metaJson.code_challenge_methods_supported, ['S256']);

  // 2. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate
  const unauth = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
  }), env);
  assert.equal(unauth.status, 401);
  assert.ok(unauth.headers.get('www-authenticate')?.includes(`resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`));

  // 3. Static MCP_API_KEY is NOT accepted on /mcp by default (fail-closed)
  const staticKeyDenied = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${env.MCP_API_KEY}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  }), env);
  assert.equal(staticKeyDenied.status, 401, 'MCP_API_KEY must not bypass OAuth on /mcp by default');

  // 4. Full OAuth flow + streaming SSE response with incremental chunk delivery
  let releaseSecondEvent;
  const gate = new Promise((resolve) => { releaseSecondEvent = resolve; });
  let seenUpstreamHeaders;

  const { fetchImpl } = createMockFetch({
    onUpstreamMcp: ({ headers }) => {
      seenUpstreamHeaders = headers;
      const enc = new TextEncoder();
      const stream = new ReadableStream({
        async start(controller) {
          controller.enqueue(enc.encode('event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"step":1}}\n\n'));
          await gate;
          controller.enqueue(enc.encode('event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"step":2}}\n\n'));
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          'content-type': 'text/event-stream; charset=utf-8',
          'mcp-session-id': headers.get('mcp-session-id') || 'upstream-session-99',
          'mcp-protocol-version': headers.get('mcp-protocol-version') || '2025-06-18',
        },
      });
    },
  });

  await withMockFetch(fetchImpl, async () => {
    const reg = await registerClient(worker, env, [CHATGPT_REDIRECT], 'ChatGPT Connector');
    assert.equal(reg.status, 201);
    const { client_id } = await reg.json();

    const verifier = makeVerifier('sse-e2e');
    const flow = await completeOAuthFlow(worker, env, { clientId: client_id, verifier, state: 'st-42' });
    assert.equal(flow.clientBack.searchParams.get('state'), 'st-42');
    assert.equal(flow.clientBack.searchParams.get('iss'), ORIGIN);
    assert.equal(flow.tokenRes.status, 200);

    // Ensure raw access/refresh tokens are hashed in DO storage keys (not stored as plaintext keys)
    const doKeys = env.AUTH_STATE._dumpKeys();
    assert.ok(doKeys.length > 0, 'OAuth state must be stored in AUTH_STATE Durable Object');
    assert.equal(doKeys.some((k) => k.includes(flow.tokens.access_token)), false);
    assert.equal(doKeys.some((k) => k.includes(flow.tokens.refresh_token)), false);

    // Call /mcp with mcp-session-id and mcp-protocol-version
    const mcpRes = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${flow.tokens.access_token}`,
        'mcp-session-id': 'client-session-abc',
        'mcp-protocol-version': '2025-06-18',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'fetch-doc', arguments: { docID: 'fixture' } } }),
    }), env);

    assert.equal(mcpRes.status, 200);
    assert.equal(mcpRes.headers.get('content-type'), 'text/event-stream; charset=utf-8');
    assert.equal(mcpRes.headers.get('mcp-session-id'), 'client-session-abc');
    assert.equal(mcpRes.headers.get('mcp-protocol-version'), '2025-06-18');
    assert.equal(mcpRes.headers.get('cache-control'), 'no-store');
    assert.equal(seenUpstreamHeaders.get('x-lark-mcp-uat'), 'u-feishu-uat-default');
    assert.equal(seenUpstreamHeaders.get('mcp-session-id'), 'client-session-abc');
    assert.equal(seenUpstreamHeaders.get('mcp-protocol-version'), '2025-06-18');
    assert.equal(seenUpstreamHeaders.get('authorization'), null, 'Worker must never forward client Bearer token to Feishu');

    // Read FIRST SSE event BEFORE releasing gate -> proves genuine streaming without buffering
    const reader = mcpRes.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (!buffer.includes('\n\n')) {
      const { done, value } = await reader.read();
      assert.equal(done, false);
      buffer += decoder.decode(value, { stream: true });
    }
    assert.ok(buffer.includes('"step":1'));
    assert.ok(!buffer.includes('"step":2'));

    releaseSecondEvent();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
    }
    buffer += decoder.decode();
    assert.ok(buffer.includes('"step":2'));

    // /status requires MCP_API_KEY and reports authorized:true without leaking UAT
    const statusDenied = await worker.fetch(new Request(`${ORIGIN}/status`), env);
    assert.equal(statusDenied.status, 401);

    const statusOk = await worker.fetch(new Request(`${ORIGIN}/status`, {
      headers: { authorization: `Bearer ${env.MCP_API_KEY}` },
    }), env);
    assert.equal(statusOk.status, 200);
    const statusBody = await statusOk.json();
    assert.equal(statusBody.ok, true);
    assert.equal(statusBody.authorized, true);
    assert.equal(statusBody.refreshTokenPresent, true);
    assert.ok(statusBody.subject.startsWith('feishu:'));
    assert.equal(JSON.stringify(statusBody).includes('u-feishu-uat-default'), false);

    // Refresh token rotation + replay revocation
    const refreshRes = await worker.fetch(new Request(`${ORIGIN}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: flow.tokens.refresh_token,
        client_id,
      }).toString(),
    }), env);
    assert.equal(refreshRes.status, 200);
    const rotated = await refreshRes.json();
    assert.notEqual(rotated.refresh_token, flow.tokens.refresh_token);

    // Replaying the old refresh token revokes the grant (invalidates the rotated access token too)
    const replayRt = await worker.fetch(new Request(`${ORIGIN}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: flow.tokens.refresh_token,
        client_id,
      }).toString(),
    }), env);
    assert.equal(replayRt.status, 400);

    const afterReplay = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${rotated.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'ping' }),
    }), env);
    assert.equal(afterReplay.status, 401, 'Refresh token replay must revoke the rotated token grant');
  });
});

test('E2E: automatic Feishu UAT refresh preserves subject binding and rejects oversized bodies (413)', async () => {
  const env = createTestEnv();
  let refreshCount = 0;

  const { fetchImpl } = createMockFetch({
    onTokenExchange: ({ body }) => {
      const payload = JSON.parse(body);
      if (payload.grant_type === 'refresh_token') {
        refreshCount += 1;
        return new Response(JSON.stringify({
          code: 0,
          data: {
            access_token: 'u-refreshed-uat',
            refresh_token: 'ur-refreshed-rt',
            expires_in: 7200,
            refresh_token_expires_in: 2592000,
          },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({
        code: 0,
        data: {
          access_token: 'u-almost-expired',
          refresh_token: 'ur-initial-rt',
          expires_in: 10, // inside REFRESH_SKEW_SECONDS (120s) -> triggers automatic refresh
          refresh_token_expires_in: 2592000,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
    onUpstreamMcp: ({ headers }) => new Response(JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: { uat: headers.get('x-lark-mcp-uat') },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  });

  await withMockFetch(fetchImpl, async () => {
    const reg = await registerClient(worker, env);
    const { client_id } = await reg.json();
    const flow = await completeOAuthFlow(worker, env, { clientId: client_id });

    // Triggers automatic refresh on first /mcp call
    const res = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${flow.tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), env);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).result.uat, 'u-refreshed-uat');
    assert.equal(refreshCount, 1);

    // Oversized /mcp body returns 413
    const huge = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${flow.tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping', params: { pad: 'x'.repeat(270 * 1024) } }),
    }), env);
    assert.equal(huge.status, 413);

    // Cross-origin browser request to /mcp returns 403
    const crossOrigin = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil.example.com',
        authorization: `Bearer ${flow.tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    }), env);
    assert.equal(crossOrigin.status, 403);

    // RFC 7009 revocation immediately invalidates access token
    const rev = await worker.fetch(new Request(`${ORIGIN}/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: flow.tokens.access_token }).toString(),
    }), env);
    assert.equal(rev.status, 200);

    const postRev = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${flow.tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'ping' }),
    }), env);
    assert.equal(postRev.status, 401);
  });
});
