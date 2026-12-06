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
  s256Sync,
  withMockFetch,
} from './helpers.mjs';

test('cached legacy DCR client completes fresh OAuth, preserving its original callback, expiry and DO authority', async () => {
  const env = createTestEnv();
  const id = 'fc_' + 'a'.repeat(22);
  const key = 'client:' + id;
  const record = { client_id: id, client_name: 'test', redirect_uris: [CHATGPT_REDIRECT], created_at: new Date().toISOString() };
  await withMockFetch(createMockFetch().fetchImpl, async () => {
    const start = opts => completeOAuthFlow(worker, env, { clientId: id, ...opts });
    assert.equal((await start()).authRes.status, 400);
    for (const patch of [{ created_at: new Date(Date.now() - 91 * 86400000).toISOString() }, { redirect_uris: ['https://example.invalid/oauth'] }, { client_id: 'different' }]) {
      await env.TOKENS.put(key, JSON.stringify({ ...record, ...patch }));
      assert.equal((await (await start()).authRes.json()).error, 'invalid_client');
    }
    await env.TOKENS.put(key, JSON.stringify(record));
    const mismatch = await start({ redirectUri: 'https://chatgpt.com/another-callback' });
    assert.equal((await mismatch.authRes.json()).error, 'invalid_redirect_uri');
    await env.TOKENS.delete(key);
    assert.equal((await start()).tokenRes.status, 200);
    env.ALLOWED_REDIRECT_URIS = '';
    assert.equal((await (await start()).authRes.json()).error, 'invalid_redirect_uri');
  });
});

test('P1-1: owner lock prevents unauthorized takeover; same-owner rebind & admin reset invalidate old tokens and clean legacy KV key', async () => {
  const env = createTestEnv();
  // Seed legacy singleton key from pre-hardening version to prove cleanup
  await env.TOKENS.put('feishu_user_token', JSON.stringify({ access_token: 'legacy-uat', refresh_token: 'legacy-rt' }));

  let currentUser = { open_id: 'ou_owner_alice', name: 'Alice' };
  let currentUat = 'u-alice-uat-1';

  const { fetchImpl } = createMockFetch({
    onTokenExchange: () => new Response(JSON.stringify({
      code: 0,
      data: {
        access_token: currentUat,
        refresh_token: `ur-${currentUat}`,
        expires_in: 7200,
        refresh_token_expires_in: 2592000,
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
    onUserInfo: () => new Response(JSON.stringify({
      code: 0,
      data: currentUser,
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
    onUpstreamMcp: ({ headers }) => new Response(JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: { seenUat: headers.get('x-lark-mcp-uat') },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  });

  await withMockFetch(fetchImpl, async () => {
    const reg1 = await registerClient(worker, env);
    assert.equal(reg1.status, 201);
    const { client_id: client1 } = await reg1.json();

    // 1. Alice performs initial bind -> legacy singleton key must be removed
    const flow1 = await completeOAuthFlow(worker, env, { clientId: client1, verifier: makeVerifier('alice1') });
    assert.equal(flow1.cbRes.status, 302);
    assert.equal(flow1.tokenRes.status, 200);
    assert.equal(await env.TOKENS.get('feishu_user_token'), null, 'Legacy singleton feishu_user_token key must be deleted on bind');

    const aliceAccess1 = flow1.tokens.access_token;
    const aliceRefresh1 = flow1.tokens.refresh_token;

    const okMcp = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${aliceAccess1}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), env);
    assert.equal(okMcp.status, 200);
    assert.equal((await okMcp.json()).result.seenUat, 'u-alice-uat-1');

    // 2. Second Feishu user (Bob) attempts to authorize WITHOUT admin reset -> MUST BE REJECTED (403)
    //    and Alice's binding + access token MUST remain intact!
    currentUser = { open_id: 'ou_attacker_bob', name: 'Bob' };
    currentUat = 'u-bob-hijack';
    const regBob = await registerClient(worker, env);
    const { client_id: clientBob } = await regBob.json();
    const bobAttempt = await completeOAuthFlow(worker, env, { clientId: clientBob, verifier: makeVerifier('bob1') });
    assert.equal(bobAttempt.cbRes.status, 403, 'Different Feishu user must not overwrite an existing owner binding');
    assert.equal(bobAttempt.tokenRes, null);

    const aliceStillWorks = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${aliceAccess1}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
    }), env);
    assert.equal(aliceStillWorks.status, 200, 'Original owner token must stay valid after rejected takeover');
    assert.equal((await aliceStillWorks.json()).result.seenUat, 'u-alice-uat-1');

    // 3. Same owner (Alice) re-authorizes -> succeeds, rotates epoch, immediately invalidates Alice's old access & refresh tokens
    currentUser = { open_id: 'ou_owner_alice', name: 'Alice' };
    currentUat = 'u-alice-uat-2';
    const flow2 = await completeOAuthFlow(worker, env, { clientId: client1, verifier: makeVerifier('alice2') });
    assert.equal(flow2.cbRes.status, 302);
    assert.equal(flow2.tokenRes.status, 200);
    const aliceAccess2 = flow2.tokens.access_token;

    const staleAccess = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${aliceAccess1}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    }), env);
    assert.equal(staleAccess.status, 401, 'Old access token must be invalidated after same-owner re-binding');

    const staleRefresh = await worker.fetch(new Request(`${ORIGIN}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: aliceRefresh1,
        client_id: client1,
      }).toString(),
    }), env);
    assert.equal(staleRefresh.status, 400, 'Old refresh token must be invalidated after same-owner re-binding');

    const freshAlice = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${aliceAccess2}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'ping' }),
    }), env);
    assert.equal(freshAlice.status, 200);
    assert.equal((await freshAlice.json()).result.seenUat, 'u-alice-uat-2');

    // 4. Admin reset (requires MCP_API_KEY) clears active owner and immediately invalidates Alice's active token
    const unauthReset = await worker.fetch(new Request(`${ORIGIN}/admin/reset-binding`, { method: 'POST' }), env);
    assert.equal(unauthReset.status, 401);

    const adminReset = await worker.fetch(new Request(`${ORIGIN}/admin/reset-binding`, {
      method: 'POST',
      headers: { authorization: `Bearer ${env.MCP_API_KEY}` },
    }), env);
    assert.equal(adminReset.status, 200);

    const postResetAlice = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${aliceAccess2}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'ping' }),
    }), env);
    assert.equal(postResetAlice.status, 401, 'Admin reset must immediately invalidate active owner tokens');

    // 5. After admin reset, Bob can legitimately bind (unless blocked by FEISHU_ALLOWED_OWNER_OPEN_IDS)
    const restrictedEnv = { ...env, FEISHU_ALLOWED_OWNER_OPEN_IDS: 'ou_owner_alice' };
    currentUser = { open_id: 'ou_attacker_bob', name: 'Bob' };
    currentUat = 'u-bob-uat-3';
    const bobBlockedByAllowlist = await completeOAuthFlow(worker, restrictedEnv, { clientId: clientBob, verifier: makeVerifier('bob2') });
    assert.equal(bobBlockedByAllowlist.cbRes.status, 403, 'Non-allowlisted Feishu owner must be rejected even on fresh bind');

    const bobAllowed = await completeOAuthFlow(worker, env, { clientId: clientBob, verifier: makeVerifier('bob3') });
    assert.equal(bobAllowed.cbRes.status, 302);
    assert.equal(bobAllowed.tokenRes.status, 200);
    const bobMcp = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${bobAllowed.tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'ping' }),
    }), env);
    assert.equal(bobMcp.status, 200);
    assert.equal((await bobMcp.json()).result.seenUat, 'u-bob-uat-3');
  });
});

test('P1-2: strict fail-closed redirect_uri allowlist (host + exact URI + port restrictions) at /register, /authorize, and /oauth/callback', async () => {
  const env = createTestEnv({ ALLOWED_REDIRECT_HOSTS: 'chatgpt.com,openai.com' });

  const maliciousUris = [
    'https://evil.example.com/callback',
    'https://notchatgpt.com/callback',
    'https://chatgpt.com@evil.example.com/callback',
    'https://chatgpt.com.evil.example.com/callback',
    'https://chatgpt.com:8443/callback',
    'http://chatgpt.com/callback',
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'https://chatgpt.com/callback#frag',
    'https://chatgpt.com/callback\\@evil.com',
    'https://chatgpt.com/callback\r\nSet-Cookie: a=b',
  ];

  // Point 1: /register must reject every disallowed URI
  for (const uri of maliciousUris) {
    const res = await registerClient(worker, env, [uri]);
    assert.equal(res.status, 400, `/register must reject disallowed redirect_uri: ${uri}`);
    const body = await res.json();
    assert.equal(body.error, 'invalid_redirect_uri');
    assert.equal(body.client_id, undefined);
  }

  // Exact URI allowlist mode (ALLOWED_REDIRECT_URIS) restricts even same-host non-callback paths
  // AND still enforces transport security (HTTPS:443 or explicit loopback HTTP).
  const exactEnv = createTestEnv({ ALLOWED_REDIRECT_URIS: `${CHATGPT_REDIRECT},http://evil.example.com/cb,http://127.0.0.1:8787/cb` });
  const sameHostOtherPath = await registerClient(worker, exactEnv, ['https://chatgpt.com/other/open-redirect']);
  assert.equal(sameHostOtherPath.status, 400, 'ALLOWED_REDIRECT_URIS must reject arbitrary paths on the same host');
  const httpRemoteInExact = await registerClient(worker, exactEnv, ['http://evil.example.com/cb']);
  assert.equal(httpRemoteInExact.status, 400, 'ALLOWED_REDIRECT_URIS must still reject non-loopback http://');
  const httpLoopbackDisabled = await registerClient(worker, exactEnv, ['http://127.0.0.1:8787/cb']);
  assert.equal(httpLoopbackDisabled.status, 400, 'ALLOWED_REDIRECT_URIS must still reject loopback http:// unless ALLOW_LOOPBACK_REDIRECT=true');
  const exactOk = await registerClient(worker, exactEnv, [CHATGPT_REDIRECT]);
  assert.equal(exactOk.status, 201);

  // Register a valid client, then simulate a policy tightening (fail-closed at /authorize and /oauth/callback)
  const reg = await registerClient(worker, env, [CHATGPT_REDIRECT]);
  assert.equal(reg.status, 201);
  const { client_id } = await reg.json();

  // Point 2: /authorize must re-validate against current policy
  const tightenedEnv = { ...env, ALLOWED_REDIRECT_HOSTS: 'openai.com' };
  const authUrl = new URL(`${ORIGIN}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', client_id);
  authUrl.searchParams.set('redirect_uri', CHATGPT_REDIRECT);
  authUrl.searchParams.set('code_challenge', s256Sync(makeVerifier('r1')));
  authUrl.searchParams.set('code_challenge_method', 'S256');
  const authDenied = await worker.fetch(new Request(authUrl.toString()), tightenedEnv);
  assert.equal(authDenied.status, 400, '/authorize must reject redirect_uri outside current policy');
  assert.equal(authDenied.headers.get('location'), null);

  // Empty ALLOWED_REDIRECT_HOSTS must fail closed
  const emptyPolicyEnv = createTestEnv({ ALLOWED_REDIRECT_HOSTS: '   ' });
  const emptyReg = await registerClient(worker, emptyPolicyEnv, [CHATGPT_REDIRECT]);
  assert.equal(emptyReg.status, 400, 'Empty ALLOWED_REDIRECT_HOSTS must fail closed');

  // Point 3: /oauth/callback must re-validate redirect_uri before exchanging code or redirecting
  const authOk = await worker.fetch(new Request(authUrl.toString()), env);
  assert.equal(authOk.status, 302);
  const pendingState = new URL(authOk.headers.get('location')).searchParams.get('state');
  const cookie = authOk.headers.get('set-cookie')?.split(';')[0] || '';

  const { fetchImpl } = createMockFetch();
  await withMockFetch(fetchImpl, async () => {
    const cbUrl = new URL(`${ORIGIN}/oauth/callback`);
    cbUrl.searchParams.set('code', 'feishu-code');
    cbUrl.searchParams.set('state', pendingState);
    const cbRes = await worker.fetch(new Request(cbUrl.toString(), {
      headers: cookie ? { cookie } : {},
    }), tightenedEnv);
    assert.equal(cbRes.status, 400, '/oauth/callback must re-validate redirect_uri against policy');
    assert.equal(cbRes.headers.get('location'), null);
  });
});

test('P1-3: mandatory PKCE S256, concurrent code/refresh exchange protection, and replay revocation', async () => {
  const env = createTestEnv();
  const reg = await registerClient(worker, env);
  assert.equal(reg.status, 201);
  const { client_id } = await reg.json();

  // Case A: Missing PKCE MUST be rejected at /authorize
  const noPkceUrl = new URL(`${ORIGIN}/authorize`);
  noPkceUrl.searchParams.set('response_type', 'code');
  noPkceUrl.searchParams.set('client_id', client_id);
  noPkceUrl.searchParams.set('redirect_uri', CHATGPT_REDIRECT);
  const noPkceRes = await worker.fetch(new Request(noPkceUrl.toString()), env);
  assert.equal(noPkceRes.status, 400, '/authorize must reject missing PKCE');
  assert.equal(noPkceRes.headers.get('location'), null);

  // Case B: method=plain MUST be rejected
  const plainUrl = new URL(noPkceUrl.toString());
  plainUrl.searchParams.set('code_challenge', 'a'.repeat(43));
  plainUrl.searchParams.set('code_challenge_method', 'plain');
  assert.equal((await worker.fetch(new Request(plainUrl.toString()), env)).status, 400);

  // Case C: malformed S256 code_challenge MUST be rejected
  const badChallengeUrl = new URL(noPkceUrl.toString());
  badChallengeUrl.searchParams.set('code_challenge', 'too-short');
  badChallengeUrl.searchParams.set('code_challenge_method', 'S256');
  assert.equal((await worker.fetch(new Request(badChallengeUrl.toString()), env)).status, 400);

  const { fetchImpl } = createMockFetch();
  await withMockFetch(fetchImpl, async () => {
    const validVerifier = makeVerifier('strict-pkce');
    const authUrl = new URL(noPkceUrl.toString());
    authUrl.searchParams.set('code_challenge', s256Sync(validVerifier));
    authUrl.searchParams.set('code_challenge_method', 'S256');
    const authRes = await worker.fetch(new Request(authUrl.toString()), env);
    assert.equal(authRes.status, 302);
    const pendingState = new URL(authRes.headers.get('location')).searchParams.get('state');
    const cookie = authRes.headers.get('set-cookie')?.split(';')[0] || '';

    const cbUrl = new URL(`${ORIGIN}/oauth/callback`);
    cbUrl.searchParams.set('code', 'feishu-code-pkce');
    cbUrl.searchParams.set('state', pendingState);
    const cbRes = await worker.fetch(new Request(cbUrl.toString(), {
      headers: cookie ? { cookie } : {},
    }), env);
    assert.equal(cbRes.status, 302);
    const authCode = new URL(cbRes.headers.get('location')).searchParams.get('code');

    // Wrong verifier / missing verifier / wrong client_id all fail with 400
    for (const badParams of [
      { grant_type: 'authorization_code', code: authCode, client_id, redirect_uri: CHATGPT_REDIRECT, code_verifier: makeVerifier('wrong') },
      { grant_type: 'authorization_code', code: authCode, client_id, redirect_uri: CHATGPT_REDIRECT },
      { grant_type: 'authorization_code', code: authCode, client_id: 'fc_wrong', redirect_uri: CHATGPT_REDIRECT, code_verifier: validVerifier },
    ]) {
      const r = await worker.fetch(new Request(`${ORIGIN}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(badParams).toString(),
      }), env);
      assert.equal(r.status, 400);
    }

    // Concurrent authorization_code exchange: AT MOST ONE 200, second is 400 AND revokes the grant!
    const redeemReq = () => worker.fetch(new Request(`${ORIGIN}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: authCode,
        client_id,
        redirect_uri: CHATGPT_REDIRECT,
        code_verifier: validVerifier,
      }).toString(),
    }), env);

    const [c1, c2] = await Promise.all([redeemReq(), redeemReq()]);
    const statuses = [c1.status, c2.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [200, 400], 'Concurrent auth code exchange must succeed at most once');
    const winner = c1.status === 200 ? await c1.json() : await c2.json();

    // Because replay occurred concurrently, the grant must now be revoked
    const afterConcurrentCodeReplay = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${winner.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), env);
    assert.equal(afterConcurrentCodeReplay.status, 401, 'Concurrent auth code replay must revoke issued grant');

    // Concurrent refresh_token exchange: AT MOST ONE 200, second is 400 AND revokes the grant!
    const freshFlow = await completeOAuthFlow(worker, env, { clientId: client_id, verifier: makeVerifier('rt-race') });
    assert.equal(freshFlow.tokenRes.status, 200);
    const refreshReq = () => worker.fetch(new Request(`${ORIGIN}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: freshFlow.tokens.refresh_token,
        client_id,
      }).toString(),
    }), env);

    const [r1, r2] = await Promise.all([refreshReq(), refreshReq()]);
    assert.deepEqual([r1.status, r2.status].sort((a, b) => a - b), [200, 400], 'Concurrent refresh exchange must succeed at most once');
    const rtWinner = r1.status === 200 ? await r1.json() : await r2.json();

    const afterConcurrentRtReplay = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${rtWinner.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
    }), env);
    assert.equal(afterConcurrentRtReplay.status, 401, 'Concurrent refresh token replay must revoke the grant');
  });
});

test('P1-4: HTML error pages strictly escape content, never leak secrets/quoted tokens, and emit hardened headers', async () => {
  const env = createTestEnv();
  const reg = await registerClient(worker, env);
  const { client_id } = await reg.json();

  const authUrl = new URL(`${ORIGIN}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', client_id);
  authUrl.searchParams.set('redirect_uri', CHATGPT_REDIRECT);
  authUrl.searchParams.set('code_challenge', s256Sync(makeVerifier('xss-test')));
  authUrl.searchParams.set('code_challenge_method', 'S256');
  const authRes = await worker.fetch(new Request(authUrl.toString()), env);
  assert.equal(authRes.status, 302);
  const pendingState = new URL(authRes.headers.get('location')).searchParams.get('state');
  const cookie = authRes.headers.get('set-cookie')?.split(';')[0] || '';

  const leakedSecret = 'super_secret_quoted_token_987654321';
  const codeSecret = 'secret_in_code_field';
  const xssPayload = `<img src=x onerror=alert(1)><script>alert("xss")</script> {"access_token":"${leakedSecret}","client_secret":"${env.FEISHU_APP_SECRET}"}`;
  const { fetchImpl } = createMockFetch({
    onTokenExchange: () => new Response(JSON.stringify({
      code: codeSecret,
      msg: xssPayload,
    }), { status: 400, headers: { 'content-type': 'application/json' } }),
  });

  await withMockFetch(fetchImpl, async () => {
    const cbUrl = new URL(`${ORIGIN}/oauth/callback`);
    cbUrl.searchParams.set('code', 'bad-code');
    cbUrl.searchParams.set('state', pendingState);
    const cbRes = await worker.fetch(new Request(cbUrl.toString(), {
      headers: cookie ? { cookie } : {},
    }), env);
    assert.equal(cbRes.status, 400);
    const body = await cbRes.text();
    assert.ok(!body.includes('<script>'), 'Raw <script> must never appear in HTML error page');
    assert.ok(!body.includes('<img src=x'), 'Raw <img> tag must never appear in HTML error page');
    assert.ok(!body.includes(leakedSecret), 'HTML error page must never echo quoted upstream secrets');
    assert.ok(!body.includes(codeSecret), 'HTML error page must never echo arbitrary text from upstream code field');
    assert.ok(!body.includes(env.FEISHU_APP_SECRET), 'HTML error page must never echo FEISHU_APP_SECRET');
    assert.ok(cbRes.headers.get('content-security-policy')?.includes("default-src 'none'"), 'HTML error page must include strict CSP');
    assert.equal(cbRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(cbRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(cbRes.headers.get('cache-control'), 'no-store');
  });
});

test('P1-5: in-flight Feishu UAT refresh cannot overwrite a newer same-owner binding epoch', async () => {
  const env = createTestEnv();
  let releaseOldRefresh;
  const oldRefreshGate = new Promise((resolve) => { releaseOldRefresh = resolve; });
  let exchangeSeq = 0;

  const { fetchImpl } = createMockFetch({
    onTokenExchange: async ({ body }) => {
      const payload = JSON.parse(body);
      if (payload.grant_type === 'refresh_token') {
        await oldRefreshGate;
        return new Response(JSON.stringify({
          code: 0,
          data: {
            access_token: 'u-stale-refreshed-uat',
            refresh_token: 'ur-stale-refreshed-rt',
            expires_in: 7200,
            refresh_token_expires_in: 2592000,
          },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      exchangeSeq += 1;
      if (exchangeSeq === 1) {
        return new Response(JSON.stringify({
          code: 0,
          data: {
            access_token: 'u-epoch1-expiring',
            refresh_token: 'ur-epoch1-rt',
            expires_in: 10, // forces refresh on /mcp
            refresh_token_expires_in: 2592000,
          },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({
        code: 0,
        data: {
          access_token: 'u-epoch2-fresh',
          refresh_token: 'ur-epoch2-rt',
          expires_in: 7200,
          refresh_token_expires_in: 2592000,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
    onUpstreamMcp: ({ headers }) => new Response(JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: { seenUat: headers.get('x-lark-mcp-uat') },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  });

  await withMockFetch(fetchImpl, async () => {
    const reg = await registerClient(worker, env);
    const { client_id } = await reg.json();

    // Epoch 1: expiring UAT
    const flow1 = await completeOAuthFlow(worker, env, { clientId: client_id, verifier: makeVerifier('ep1') });
    assert.equal(flow1.tokenRes.status, 200);

    // Start in-flight /mcp using epoch 1 token -> blocks while awaiting Feishu refresh_token exchange
    const inflightPromise = worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${flow1.tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), env);

    // While refresh is in flight, same owner completes re-bind (Epoch 2)
    const flow2 = await completeOAuthFlow(worker, env, { clientId: client_id, verifier: makeVerifier('ep2') });
    assert.equal(flow2.tokenRes.status, 200);

    // Now release the stale epoch 1 refresh response
    releaseOldRefresh();
    const staleInflightRes = await inflightPromise;
    const staleBody = await staleInflightRes.json();
    assert.ok(staleBody.error, 'In-flight request from superseded epoch must abort instead of forwarding stale UAT');

    // Epoch 2 token MUST still get u-epoch2-fresh (NOT overwritten by u-stale-refreshed-uat!)
    const epoch2Mcp = await worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${flow2.tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
    }), env);
    assert.equal(epoch2Mcp.status, 200);
    assert.equal((await epoch2Mcp.json()).result.seenUat, 'u-epoch2-fresh');
  });
});

test('P1-extra: browser binding cookie prevents login CSRF without destroying legitimate pending transaction', async () => {
  const env = createTestEnv();
  const reg = await registerClient(worker, env);
  const { client_id } = await reg.json();

  const authUrl = new URL(`${ORIGIN}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', client_id);
  authUrl.searchParams.set('redirect_uri', CHATGPT_REDIRECT);
  authUrl.searchParams.set('code_challenge', s256Sync(makeVerifier('csrf')));
  authUrl.searchParams.set('code_challenge_method', 'S256');
  const authRes = await worker.fetch(new Request(authUrl.toString()), env);
  assert.equal(authRes.status, 302);
  const setCookie = authRes.headers.get('set-cookie') || '';
  assert.ok(setCookie.includes('HttpOnly'), 'Authorize redirect must set HttpOnly browser binding cookie');
  assert.ok(setCookie.includes('SameSite=Lax'), 'Browser binding cookie must use SameSite=Lax');
  assert.ok(setCookie.includes('Secure'), 'HTTPS browser binding cookie must include Secure');

  const validCookiePair = setCookie.split(';')[0];
  const cookieName = validCookiePair.split('=')[0];
  const pendingState = new URL(authRes.headers.get('location')).searchParams.get('state');

  const { fetchImpl } = createMockFetch();
  await withMockFetch(fetchImpl, async () => {
    const cbUrl = new URL(`${ORIGIN}/oauth/callback`);
    cbUrl.searchParams.set('code', 'feishu-code');
    cbUrl.searchParams.set('state', pendingState);

    // 1. Callback without cookie -> rejected 403, does NOT consume pending
    const noCookieRes = await worker.fetch(new Request(cbUrl.toString()), env);
    assert.equal(noCookieRes.status, 403, 'Callback without browser binding cookie must be rejected');

    // 2. Callback with wrong cookie -> rejected 403, does NOT consume pending
    const wrongCookieRes = await worker.fetch(new Request(cbUrl.toString(), {
      headers: { cookie: `${cookieName}=forged_cookie_value` },
    }), env);
    assert.equal(wrongCookieRes.status, 403, 'Callback with wrong browser binding cookie must be rejected with 403');

    // 3. Legitimate user callback with the valid cookie STILL succeeds (302)!
    const validCbRes = await worker.fetch(new Request(cbUrl.toString(), {
      headers: { cookie: validCookiePair },
    }), env);
    assert.equal(validCbRes.status, 302, 'Legitimate callback after spoofed CSRF attempt must still succeed');
  });
});

test('P1-6: revoking grant during in-flight UAT refresh aborts before calling upstream MCP (zero upstream calls)', async () => {
  const env = createTestEnv();
  let releaseRefresh;
  const refreshGate = new Promise((resolve) => { releaseRefresh = resolve; });
  let upstreamMcpCalls = 0;

  const { fetchImpl } = createMockFetch({
    onTokenExchange: async ({ body }) => {
      const payload = JSON.parse(body);
      if (payload.grant_type === 'refresh_token') {
        await refreshGate;
        return new Response(JSON.stringify({
          code: 0,
          data: {
            access_token: 'u-refreshed-after-revoke',
            refresh_token: 'ur-refreshed-after-revoke',
            expires_in: 7200,
            refresh_token_expires_in: 2592000,
          },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({
        code: 0,
        data: {
          access_token: 'u-expiring-before-revoke',
          refresh_token: 'ur-expiring-before-revoke',
          expires_in: 10, // triggers refresh
          refresh_token_expires_in: 2592000,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
    onUpstreamMcp: () => {
      upstreamMcpCalls += 1;
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { ok: true } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await withMockFetch(fetchImpl, async () => {
    const reg = await registerClient(worker, env);
    const { client_id } = await reg.json();
    const flow = await completeOAuthFlow(worker, env, { clientId: client_id, verifier: makeVerifier('revoke-race') });
    assert.equal(flow.tokenRes.status, 200);

    // Start in-flight /mcp call (blocks on Feishu UAT refresh)
    const inflightMcp = worker.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${flow.tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), env);

    // Revoke grant while refresh is in flight
    const revRes = await worker.fetch(new Request(`${ORIGIN}/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: flow.tokens.access_token }).toString(),
    }), env);
    assert.equal(revRes.status, 200);

    // Release Feishu refresh response
    releaseRefresh();
    const mcpRes = await inflightMcp;
    assert.equal(mcpRes.status, 401, 'In-flight /mcp whose grant was revoked during refresh must return 401');
    assert.equal(upstreamMcpCalls, 0, 'Revoked grant must produce ZERO upstream Feishu MCP calls');
  });
});

test('P2-guards: missing AUTH_STATE DO fails closed (503) and legacy KV cleanup failure is surfaced explicitly', async () => {
  // Missing AUTH_STATE binding MUST fail closed with 503 (never silently fall back to eventually consistent KV)
  const noDoEnv = createTestEnv({ AUTH_STATE: undefined });
  const regRes = await registerClient(worker, noDoEnv);
  assert.equal(regRes.status, 503, 'Missing AUTH_STATE Durable Object must fail closed with 503');

  // Legacy KV delete failure on /admin/reset-binding preserves DO revocation AND explicitly reports failure
  const env = createTestEnv();
  await env.TOKENS.put('feishu_user_token', JSON.stringify({ access_token: 'legacy' }));
  env.TOKENS.failDelete = true;

  const resetFail = await worker.fetch(new Request(`${ORIGIN}/admin/reset-binding`, {
    method: 'POST',
    headers: { authorization: `Bearer ${env.MCP_API_KEY}` },
  }), env);
  assert.equal(resetFail.status, 500, 'Legacy KV cleanup failure must not report 200 success');
  const failBody = await resetFail.json();
  assert.equal(failBody.reset, true, 'DO revocation should still have been applied');
  assert.equal(failBody.legacyKvCleaned, false, 'Response must explicitly flag legacyKvCleaned=false');

  // Retrying after KV recovers succeeds idempotently
  env.TOKENS.failDelete = false;
  const resetRetry = await worker.fetch(new Request(`${ORIGIN}/admin/reset-binding`, {
    method: 'POST',
    headers: { authorization: `Bearer ${env.MCP_API_KEY}` },
  }), env);
  assert.equal(resetRetry.status, 200);
  const okBody = await resetRetry.json();
  assert.equal(okBody.legacyKvCleaned, true);
  assert.equal(await env.TOKENS.get('feishu_user_token'), null);
});
