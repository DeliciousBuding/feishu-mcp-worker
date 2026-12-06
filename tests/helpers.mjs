import { createHash } from 'node:crypto';
import { AuthStateDO } from '../src/index.js';

/**
 * Deterministic in-memory Cloudflare KVNamespace mock supporting string/json reads,
 * expirationTtl, optional delete failure injection, and key inspection.
 */
export class MemoryKV {
  constructor(nowMs = () => Date.now()) {
    this.map = new Map();
    this.nowMs = nowMs;
    this.failDelete = false;
  }

  _getEntry(key) {
    const entry = this.map.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs !== null && this.nowMs() >= entry.expiresAtMs) {
      this.map.delete(key);
      return null;
    }
    return entry;
  }

  async get(key, type) {
    const entry = this._getEntry(key);
    if (!entry) return null;
    if (type === 'json') return JSON.parse(entry.value);
    return entry.value;
  }

  async put(key, value, options) {
    const ttl = options?.expirationTtl;
    const expiresAtMs = ttl !== undefined && ttl > 0 ? this.nowMs() + ttl * 1000 : null;
    this.map.set(key, { value: String(value), expiresAtMs });
  }

  async delete(key) {
    if (this.failDelete) {
      throw new Error('simulated KV delete failure');
    }
    this.map.delete(key);
  }

  keys() {
    const out = [];
    for (const k of this.map.keys()) {
      if (this._getEntry(k)) out.push(k);
    }
    return out;
  }
}

/**
 * In-memory Durable Object Namespace mock hosting the real AuthStateDO class
 * so every test exercises the exact `env.AUTH_STATE.get(...).fetch(...)` RPC path.
 */
export function createMockDurableObjectNamespace() {
  const instances = new Map();

  function makeStorage() {
    const store = new Map();
    return {
      async get(key) {
        const raw = store.get(key);
        return raw === undefined ? undefined : JSON.parse(raw);
      },
      async put(key, value) {
        store.set(key, JSON.stringify(value));
      },
      async delete(key) {
        return store.delete(key);
      },
      _keys() {
        return [...store.keys()];
      },
    };
  }

  return {
    idFromName(name) {
      return `do-id:${name}`;
    },
    get(id) {
      let entry = instances.get(id);
      if (!entry) {
        const storage = makeStorage();
        const instance = new AuthStateDO({ storage });
        entry = { storage, instance };
        instances.set(id, entry);
      }
      return {
        async fetch(input, init) {
          const req = input instanceof Request ? input : new Request(input, init);
          return entry.instance.fetch(req);
        },
      };
    },
    _dumpKeys(name = 'singleton') {
      const entry = instances.get(`do-id:${name}`);
      return entry ? entry.storage._keys() : [];
    },
  };
}

export function s256Sync(verifier) {
  return createHash('sha256').update(verifier).digest('base64url');
}

export function makeVerifier(seed = 'verifier') {
  return `${seed}_${'a'.repeat(48)}`.slice(0, 64);
}

export function extractSetCookiePair(response) {
  const raw = response.headers.get('set-cookie');
  if (!raw) return '';
  return raw.split(';')[0].trim();
}

export function createMockFetch({
  onTokenExchange,
  onUserInfo,
  onUpstreamMcp,
} = {}) {
  const calls = [];
  const fetchImpl = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = init.method || (typeof input === 'string' ? 'GET' : input.method) || 'GET';
    const headers = new Headers(init.headers || {});
    const body = typeof init.body === 'string' ? init.body : undefined;
    calls.push({ url, method, headers, body });

    if (url.startsWith('https://open.feishu.cn/open-apis/authen/v2/oauth/token')) {
      if (onTokenExchange) return onTokenExchange({ url, method, headers, body, calls });
      return new Response(JSON.stringify({
        code: 0,
        data: {
          access_token: 'u-feishu-uat-default',
          refresh_token: 'ur-feishu-rt-default',
          expires_in: 7200,
          refresh_token_expires_in: 2592000,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }

    if (url.startsWith('https://open.feishu.cn/open-apis/authen/v1/user_info')) {
      if (onUserInfo) return onUserInfo({ url, method, headers, body, calls });
      return new Response(JSON.stringify({
        code: 0,
        data: {
          open_id: 'ou_default_owner',
          union_id: 'on_default_union',
          name: 'Default Owner',
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }

    if (url.startsWith('https://mcp.feishu.cn/mcp')) {
      if (onUpstreamMcp) return onUpstreamMcp({ url, method, headers, body, calls });
      return new Response(JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: { ok: true },
      }), {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'mcp-session-id': headers.get('mcp-session-id') || 'upstream-sess-1',
        },
      });
    }

    throw new Error(`Unexpected outbound fetch URL in offline test: ${url}`);
  };
  return { fetchImpl, calls };
}

export async function withMockFetch(fetchImpl, fn) {
  const original = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  try {
    return await fn();
  } finally {
    globalThis.fetch = original;
  }
}

export function createTestEnv(overrides = {}) {
  return {
    TOKENS: new MemoryKV(),
    AUTH_STATE: createMockDurableObjectNamespace(),
    FEISHU_APP_ID: 'cli_test_app_id',
    FEISHU_APP_SECRET: 'test_feishu_app_secret_do_not_leak',
    MCP_API_KEY: 'test_mcp_api_key_value_0123456789',
    ALLOWED_REDIRECT_HOSTS: 'chatgpt.com,openai.com',
    ...overrides,
  };
}

export const ORIGIN = 'https://feishu-mcp.example.workers.dev';
export const CHATGPT_REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect';

export async function registerClient(worker, env, redirectUris = [CHATGPT_REDIRECT], clientName = 'ChatGPT') {
  const req = new Request(`${ORIGIN}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: clientName, redirect_uris: redirectUris }),
  });
  return worker.fetch(req, env);
}

export async function completeOAuthFlow(worker, env, {
  clientId,
  redirectUri = CHATGPT_REDIRECT,
  verifier = makeVerifier('pkce'),
  state = 'client-state-1',
  feishuCode = 'feishu-auth-code-1',
} = {}) {
  const challenge = s256Sync(verifier);
  const authUrl = new URL(`${ORIGIN}/authorize`);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  const authRes = await worker.fetch(new Request(authUrl.toString(), { method: 'GET' }), env);
  if (authRes.status !== 302) {
    return { authRes, cbRes: null, clientBack: null, workerCode: null, tokenRes: null, tokens: null };
  }
  const feishuRedirect = new URL(authRes.headers.get('location'));
  const pendingState = feishuRedirect.searchParams.get('state');
  const cookie = extractSetCookiePair(authRes);

  const cbUrl = new URL(`${ORIGIN}/oauth/callback`);
  cbUrl.searchParams.set('code', feishuCode);
  cbUrl.searchParams.set('state', pendingState);

  const cbHeaders = new Headers();
  if (cookie) cbHeaders.set('cookie', cookie);

  const cbRes = await worker.fetch(new Request(cbUrl.toString(), { method: 'GET', headers: cbHeaders }), env);
  if (cbRes.status !== 302) {
    return { authRes, cbRes, clientBack: null, workerCode: null, tokenRes: null, tokens: null };
  }
  const clientBack = new URL(cbRes.headers.get('location'));
  const workerCode = clientBack.searchParams.get('code');

  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code: workerCode,
    client_id: clientId,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  const tokenRes = await worker.fetch(new Request(`${ORIGIN}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: tokenBody.toString(),
  }), env);

  return { authRes, cbRes, clientBack, workerCode, tokenRes, tokens: tokenRes.status === 200 ? await tokenRes.clone().json() : null };
}
