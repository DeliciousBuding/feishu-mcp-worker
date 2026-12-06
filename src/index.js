/**
 * Feishu MCP gateway for ChatGPT connectors.
 *
 * ChatGPT -> this Worker (OAuth 2.1 + S256 PKCE) -> mcp.feishu.cn/mcp (X-Lark-MCP-UAT)
 *
 * Security model (aligned with @cf-mcp-kit/core invariants INV-1..INV-8):
 * - Single-tenant owner lock: first Feishu bind (or FEISHU_ALLOWED_OWNER_OPEN_IDS allowlist)
 *   locks the active owner subject; other Feishu accounts cannot overwrite the binding without
 *   an explicit admin reset (`POST /admin/reset-binding` authenticated with `MCP_API_KEY`).
 * - Same-owner re-binding or admin reset rotates/clears the active `binding_epoch`, immediately
 *   invalidating all previously issued OAuth access and refresh tokens.
 * - Strongly consistent authority via Durable Object (`AUTH_STATE`, SQLite-backed) for owner
 *   binding, epoch checks, grant revocation, atomic single-use auth-code / refresh-token
 *   consumption, and epoch-conditional Feishu UAT refresh commits (eliminating KV eventual-
 *   consistency staleness and concurrent double-exchange races).
 * - Fail-closed `redirect_uri` allowlist (exact URIs or strict HTTPS-443 host policy) enforced
 *   at `/register`, `/authorize`, and `/oauth/callback`.
 * - Mandatory OAuth 2.1 PKCE S256 with constant-time verification and strict `client_id` /
 *   `redirect_uri` binding.
 * - Per-transaction HttpOnly SameSite=Lax browser-binding cookie prevents OAuth login CSRF
 *   without letting forged requests destroy a legitimate pending authorization.
 * - HTML error pages strictly escape all text, never echo untrusted upstream bodies/secrets,
 *   and emit hardened CSP / X-Frame-Options headers.
 * - Upstream JSON/SSE streaming plus bidirectional `mcp-session-id` and `mcp-protocol-version`
 *   pass-through preserved.
 */

import { allowedTools, routeTools } from './tool-discovery.js';
import { createBotToolsHandler } from './bot-tools.js';

const UPSTREAM = "https://mcp.feishu.cn/mcp";
const FEISHU_AUTHORIZE = "https://accounts.feishu.cn/open-apis/authen/v1/authorize";
const TOKEN_ENDPOINT = "https://open.feishu.cn/open-apis/authen/v2/oauth/token";
const FEISHU_USER_INFO = "https://open.feishu.cn/open-apis/authen/v1/user_info";

const LEGACY_KV_TOKEN = "feishu_user_token";
const SCOPES = [
  "offline_access",
  "docs:doc",
  "docx:document",
  "docx:document:readonly",
  "docx:document:create",
  "docs:document.content:read",
  "docs:document.comment:read",
  "docs:document.comment:write_only",
  "drive:drive",
  "drive:drive:readonly",
  "drive:file",
  "drive:file:readonly",
  "drive:file:upload",
  "wiki:wiki",
  "wiki:wiki:readonly",
  "wiki:node:read",
  "wiki:node:create",
  "wiki:space:read",
  "sheets:spreadsheet",
  "sheets:spreadsheet:readonly",
  "bitable:app",
  "bitable:app:readonly",
  "board:whiteboard:node:read",
  "calendar:calendar",
  "calendar:calendar:readonly",
  "task:task:read",
  "task:task:write",
  "search:docs:read",
  "search:message",
  "contact:user.base:readonly",
  "contact:contact.base:readonly",
  "contact:user.employee_id:readonly",
  "im:chat:readonly",
  "im:message:readonly",
  "im:message",
].join(" ");
const REFRESH_SKEW_SECONDS = 120;
const ACCESS_TOKEN_TTL = 3600;
const REFRESH_TOKEN_TTL = 2592000;
const GRANT_TTL = 2592000;
const PENDING_TTL = 600;
const AUTH_CODE_TTL = 300;
const CLIENT_TTL = 90 * 24 * 3600;
const MAX_REGISTER_BODY_BYTES = 16 * 1024;
const MAX_TOKEN_BODY_BYTES = 16 * 1024;
const MAX_MCP_BODY_BYTES = 256 * 1024;

const DEFAULT_ALLOWED_REDIRECT_HOSTS = ["chatgpt.com", "openai.com"];

const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const DANGEROUS_SCHEMES = new Set([
  "javascript:", "data:", "vbscript:", "file:", "blob:", "about:", "mailto:",
]);
const OAUTH_TX_COOKIE_PREFIX = "feishu_tx_";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const HEX_LUT = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

/* ------------------------------------------------------------------ */
/* Strongly Consistent Auth State Core (Shared by DO & Local Fallback)*/
/* ------------------------------------------------------------------ */

/**
 * Single-writer strongly consistent authority logic.
 * In Cloudflare Workers production (`env.AUTH_STATE` Durable Object), all operations
 * execute inside one single-threaded Durable Object instance backed by transactional
 * storage, guaranteeing linearizability across PoPs and atomic single-use consumption.
 */
class AuthStateCore {
  constructor(storage) {
    this.storage = storage; // { get(k), put(k, v), delete(k) }
    this._queue = Promise.resolve();
  }

  _serialize(fn) {
    const next = this._queue.then(fn, fn);
    this._queue = next.then(() => undefined, () => undefined);
    return next;
  }

  _nowSec(nowMs) {
    return Math.floor((nowMs ?? Date.now()) / 1000);
  }

  async _getLive(key, nowMs) {
    const entry = await this.storage.get(key);
    if (!entry) return null;
    if (entry.expMs !== null && entry.expMs !== undefined && (nowMs ?? Date.now()) >= entry.expMs) {
      await this.storage.delete(key);
      return null;
    }
    return entry.value;
  }

  async _put(key, value, ttlSeconds, nowMs) {
    const expMs = ttlSeconds !== undefined && ttlSeconds > 0
      ? (nowMs ?? Date.now()) + ttlSeconds * 1000
      : null;
    await this.storage.put(key, { value, expMs });
  }

  async _delete(key) {
    await this.storage.delete(key);
  }

  async _revokeGrantUnlocked(grantId, nowMs) {
    if (!grantId) return;
    const grant = await this._getLive("grant:" + grantId, nowMs);
    if (grant && !grant.revoked) {
      const remaining = Math.max(60, grant.expires_at - this._nowSec(nowMs));
      await this._put("grant:" + grantId, { ...grant, revoked: true }, remaining, nowMs);
    }
  }

  async _isGrantAndBindingActiveUnlocked(rec, nowMs) {
    if (!rec || !rec.subject || !rec.binding_epoch || !rec.grant_id) return null;
    const nowSec = this._nowSec(nowMs);
    const grant = await this._getLive("grant:" + rec.grant_id, nowMs);
    const active = await this._getLive("active_binding", nowMs);
    if (!grant || grant.revoked || grant.expires_at <= nowSec) return null;
    if (!active || !active.subject || !active.binding_epoch) return null;
    if (grant.subject !== rec.subject || grant.binding_epoch !== rec.binding_epoch) return null;
    if (active.subject !== rec.subject || active.binding_epoch !== rec.binding_epoch) return null;
    return { grant, active };
  }

  dispatch(op, payload) {
    return this._serialize(async () => {
      const nowMs = Date.now();
      const nowSec = this._nowSec(nowMs);

      switch (op) {
        case "putClient": {
          await this._put("client:" + payload.client_id, payload.record, payload.ttlSeconds, nowMs);
          return { ok: true };
        }
        case "getClient": {
          const client = await this._getLive("client:" + payload.client_id, nowMs);
          return { ok: true, client };
        }
        case "importClient": {
          const key = "client:" + payload.record.client_id;
          let client = await this._getLive(key, nowMs);
          if (!client && payload.expiresAt > nowMs) {
            client = payload.record;
            await this.storage.put(key, { value: client, expMs: payload.expiresAt });
          }
          return { ok: true, client };
        }
        case "putPending": {
          await this._put(payload.key, payload.record, payload.ttlSeconds, nowMs);
          return { ok: true };
        }
        case "getPending": {
          const pending = await this._getLive(payload.key, nowMs);
          return { ok: true, pending };
        }
        case "consumePending": {
          const pending = await this._getLive(payload.key, nowMs);
          if (!pending) return { ok: false, error: "not_found" };
          await this._delete(payload.key);
          return { ok: true, pending };
        }
        case "bindOwnerAndIssueCode": {
          const { owner, feishuToken, allowedOpenIds, grantId, codeKey, codeRecord, codeTtlSeconds } = payload;
          if (Array.isArray(allowedOpenIds) && allowedOpenIds.length > 0) {
            if (!owner.openId || !allowedOpenIds.includes(owner.openId)) {
              return { ok: false, status: 403, error: "owner_not_allowed" };
            }
          }
          const existing = await this._getLive("active_binding", nowMs);
          if (existing && existing.subject && existing.subject !== owner.subject) {
            return { ok: false, status: 403, error: "owner_locked" };
          }

          const bindingEpoch = randomToken(16);
          const tokenRecord = {
            subject: owner.subject,
            binding_epoch: bindingEpoch,
            access_token: feishuToken.access_token,
            refresh_token: feishuToken.refresh_token || null,
            expires_at: nowSec + Number(feishuToken.expires_in || 7200),
            refresh_expires_at: feishuToken.refresh_token_expires_in
              ? nowSec + Number(feishuToken.refresh_token_expires_in)
              : null,
            updated_at: new Date(nowMs).toISOString(),
          };
          const activeRecord = {
            subject: owner.subject,
            label: owner.label,
            binding_epoch: bindingEpoch,
            updated_at: new Date(nowMs).toISOString(),
          };
          const grantExpiresAt = nowSec + GRANT_TTL;

          await this._put("feishu_token:" + owner.subject, tokenRecord, undefined, nowMs);
          await this._put("active_binding", activeRecord, undefined, nowMs);
          await this._put(
            "grant:" + grantId,
            {
              grant_id: grantId,
              client_id: codeRecord.client_id,
              subject: owner.subject,
              binding_epoch: bindingEpoch,
              revoked: false,
              created_at: nowSec,
              expires_at: grantExpiresAt,
            },
            GRANT_TTL,
            nowMs,
          );
          await this._put(
            codeKey,
            {
              ...codeRecord,
              subject: owner.subject,
              binding_epoch: bindingEpoch,
              grant_id: grantId,
            },
            codeTtlSeconds,
            nowMs,
          );
          return { ok: true, active: activeRecord };
        }
        case "resetBinding": {
          const existing = await this._getLive("active_binding", nowMs);
          if (existing?.subject) {
            await this._delete("feishu_token:" + existing.subject);
          }
          await this._delete("active_binding");
          return { ok: true, hadBinding: Boolean(existing?.subject) };
        }
        case "consumeAuthCodeAndIssue": {
          const { codeKey, clientId, redirectUri, requestedResource, expectedResourceUrl, verifier, issuer } = payload;
          const usedKey = "code_used:" + codeKey;
          const unused = await this._getLive(codeKey, nowMs);
          const rec = unused || (await this._getLive(usedKey, nowMs));
          if (!rec) return { ok: false, error: "invalid_grant", description: "code expired or unknown" };
          if (rec.client_id !== clientId) return { ok: false, error: "invalid_grant", description: "client_id mismatch" };
          if (rec.redirect_uri !== redirectUri) return { ok: false, error: "invalid_grant", description: "redirect_uri mismatch" };
          if (requestedResource && requestedResource !== rec.resource && requestedResource !== expectedResourceUrl) {
            return { ok: false, error: "invalid_target", description: "resource mismatch" };
          }
          const pkceOk = await verifyPkceS256(verifier, rec.code_challenge);
          if (!pkceOk) return { ok: false, error: "invalid_grant", description: "PKCE verification failed" };

          if (!unused) {
            await this._revokeGrantUnlocked(rec.grant_id, nowMs);
            return { ok: false, error: "invalid_grant", description: "authorization code already used" };
          }

          await this._put(usedKey, rec, GRANT_TTL, nowMs);
          await this._delete(codeKey);

          const activeState = await this._isGrantAndBindingActiveUnlocked(rec, nowMs);
          if (!activeState) {
            return { ok: false, error: "invalid_grant", description: "upstream binding changed or grant revoked" };
          }

          const issued = await this._issueTokenPairUnlocked({
            clientId: rec.client_id,
            subject: rec.subject,
            bindingEpoch: rec.binding_epoch,
            grantId: rec.grant_id,
            grantExpiresAt: activeState.grant.expires_at,
            issuer,
            audience: rec.resource || expectedResourceUrl,
            nowMs,
          });
          if (!issued) {
            return { ok: false, error: "invalid_grant", description: "grant expired" };
          }
          return { ok: true, tokens: issued };
        }
        case "rotateRefreshToken": {
          const { rtKey, clientId, issuer, audience } = payload;
          const usedKey = "refresh_used:" + rtKey;
          const rec = await this._getLive(rtKey, nowMs);
          if (!rec) {
            const used = await this._getLive(usedKey, nowMs);
            if (used && used.client_id === clientId && used.issuer === issuer) {
              await this._revokeGrantUnlocked(used.grant_id, nowMs);
            }
            return { ok: false, error: "invalid_grant", description: "refresh token expired or unknown" };
          }
          if (rec.client_id !== clientId || rec.issuer !== issuer || rec.audience !== audience) {
            return { ok: false, error: "invalid_grant", description: "client_id mismatch" };
          }
          if (rec.exp <= nowSec) {
            await this._delete(rtKey);
            return { ok: false, error: "invalid_grant", description: "refresh token expired" };
          }
          const activeState = await this._isGrantAndBindingActiveUnlocked(rec, nowMs);
          if (!activeState) {
            return { ok: false, error: "invalid_grant", description: "upstream binding changed or grant revoked" };
          }

          const remainingGrantSec = activeState.grant.expires_at - nowSec;
          if (remainingGrantSec <= 0) {
            return { ok: false, error: "invalid_grant", description: "grant expired" };
          }

          await this._put(usedKey, rec, Math.max(60, remainingGrantSec), nowMs);
          await this._delete(rtKey);

          const issued = await this._issueTokenPairUnlocked({
            clientId: rec.client_id,
            subject: rec.subject,
            bindingEpoch: rec.binding_epoch,
            grantId: rec.grant_id,
            grantExpiresAt: activeState.grant.expires_at,
            issuer,
            audience: rec.audience,
            nowMs,
          });
          if (!issued) {
            return { ok: false, error: "invalid_grant", description: "grant expired" };
          }
          return { ok: true, tokens: issued };
        }
        case "revokeToken": {
          const { tokenKeys, issuer, clientId } = payload;
          for (const key of tokenKeys) {
            const rec = await this._getLive(key, nowMs);
            if (rec && rec.issuer === issuer && (!clientId || clientId === rec.client_id)) {
              await this._revokeGrantUnlocked(rec.grant_id, nowMs);
              await this._delete(key);
            }
          }
          return { ok: true };
        }
        case "verifyAccessAndGetUat": {
          const { atKey, issuer, audience, allowStaticApiKey } = payload;
          let subject;
          let bindingEpoch;
          if (allowStaticApiKey) {
            const active = await this._getLive("active_binding", nowMs);
            if (!active || !active.subject) return { ok: false, status: 401, error: "no_active_binding" };
            subject = active.subject;
            bindingEpoch = active.binding_epoch;
          } else {
            const rec = await this._getLive(atKey, nowMs);
            if (!rec || rec.exp <= nowSec || rec.issuer !== issuer || rec.audience !== audience) {
              return { ok: false, status: 401, error: "invalid_token" };
            }
            const activeState = await this._isGrantAndBindingActiveUnlocked(rec, nowMs);
            if (!activeState) {
              return { ok: false, status: 401, error: "binding_inactive_or_revoked" };
            }
            subject = rec.subject;
            bindingEpoch = rec.binding_epoch;
          }

          const stored = await this._getLive("feishu_token:" + subject, nowMs);
          if (!stored || stored.subject !== subject || stored.binding_epoch !== bindingEpoch) {
            return { ok: false, status: 401, error: "binding_inactive" };
          }
          if (stored.access_token && stored.expires_at - REFRESH_SKEW_SECONDS > nowSec) {
            return { ok: true, needsRefresh: false, uat: stored.access_token, subject, bindingEpoch };
          }
          if (!stored.refresh_token) {
            return { ok: false, status: 401, error: "no_refresh_token" };
          }
          return {
            ok: true,
            needsRefresh: true,
            refreshToken: stored.refresh_token,
            subject,
            bindingEpoch,
          };
        }
        case "commitRefreshedUat": {
          const { subject, expectedEpoch, refreshed, atKey, issuer, audience, allowStaticApiKey } = payload;
          const active = await this._getLive("active_binding", nowMs);
          if (!active || active.subject !== subject || active.binding_epoch !== expectedEpoch) {
            return { ok: false, status: 401, error: "epoch_superseded" };
          }
          const stored = await this._getLive("feishu_token:" + subject, nowMs);
          if (!stored || stored.subject !== subject || stored.binding_epoch !== expectedEpoch) {
            return { ok: false, status: 401, error: "epoch_superseded" };
          }
          const updated = {
            subject,
            binding_epoch: expectedEpoch,
            access_token: refreshed.access_token,
            refresh_token: refreshed.refresh_token || stored.refresh_token || null,
            expires_at: nowSec + Number(refreshed.expires_in || 7200),
            refresh_expires_at: refreshed.refresh_token_expires_in
              ? nowSec + Number(refreshed.refresh_token_expires_in)
              : stored.refresh_expires_at || null,
            updated_at: new Date(nowMs).toISOString(),
          };
          // Commit the refreshed upstream UAT for the active binding epoch (safe because epoch still matches)
          await this._put("feishu_token:" + subject, updated, undefined, nowMs);

          // Re-verify caller's access token and grant AFTER refresh before releasing UAT
          if (!allowStaticApiKey) {
            const rec = await this._getLive(atKey, nowMs);
            if (!rec || rec.exp <= nowSec || rec.issuer !== issuer || rec.audience !== audience) {
              return { ok: false, status: 401, error: "token_revoked_during_refresh" };
            }
            const activeState = await this._isGrantAndBindingActiveUnlocked(rec, nowMs);
            if (!activeState) {
              return { ok: false, status: 401, error: "grant_revoked_during_refresh" };
            }
          }
          return { ok: true, uat: updated.access_token };
        }
        case "getStatus": {
          const active = await this._getLive("active_binding", nowMs);
          if (!active || !active.subject) return { ok: true, authorized: false };
          const stored = await this._getLive("feishu_token:" + active.subject, nowMs);
          if (!stored) return { ok: true, authorized: false };
          return {
            ok: true,
            authorized: true,
            subject: active.subject,
            accessTokenExpiresInSeconds: stored.expires_at - nowSec,
            refreshTokenPresent: Boolean(stored.refresh_token),
            refreshTokenExpiresInSeconds: stored.refresh_expires_at ? stored.refresh_expires_at - nowSec : null,
            updatedAt: stored.updated_at || null,
          };
        }
        case "getBotChatId": {
          const { subject } = payload;
          if (!subject) return { ok: true, chatId: null };
          const rec = await this._getLive("bot_chat:" + subject, nowMs);
          return { ok: true, chatId: rec?.chat_id || null };
        }
        case "setBotChatId": {
          const { subject, chatId } = payload;
          if (!subject || !chatId) return { ok: false, error: "invalid_params" };
          const existing = await this._getLive("bot_chat:" + subject, nowMs);
          if (existing?.chat_id !== chatId) {
            await this._put("bot_chat:" + subject, { chat_id: chatId, updated_at: nowSec }, undefined, nowMs);
          }
          return { ok: true };
        }
        default:
          return { ok: false, error: "unknown_op" };
      }
    });
  }

  async _issueTokenPairUnlocked({ clientId, subject, bindingEpoch, grantId, grantExpiresAt, issuer, audience, nowMs }) {
    const nowSec = this._nowSec(nowMs);
    const remainingGrantSec = grantExpiresAt - nowSec;
    if (remainingGrantSec <= 0) return null;

    const accessTtl = Math.min(ACCESS_TOKEN_TTL, remainingGrantSec);
    const refreshTtl = Math.min(REFRESH_TOKEN_TTL, remainingGrantSec);
    const access = "at_" + randomToken(32);
    const refresh = "rt_" + randomToken(32);
    const [atKey, rtKey] = await Promise.all([
      hashKey("token", access),
      hashKey("refresh", refresh),
    ]);

    await this._put(
      atKey,
      {
        client_id: clientId,
        subject,
        binding_epoch: bindingEpoch,
        grant_id: grantId,
        issuer,
        audience,
        exp: nowSec + accessTtl,
      },
      accessTtl,
      nowMs,
    );
    await this._put(
      rtKey,
      {
        client_id: clientId,
        subject,
        binding_epoch: bindingEpoch,
        grant_id: grantId,
        issuer,
        audience,
        exp: nowSec + refreshTtl,
      },
      refreshTtl,
      nowMs,
    );

    return {
      access_token: access,
      token_type: "Bearer",
      expires_in: accessTtl,
      refresh_token: refresh,
      scope: SCOPES,
    };
  }
}

/**
 * Strongly consistent Cloudflare Durable Object hosting AuthStateCore.
 */
export class AuthStateDO {
  constructor(state) {
    this.core = new AuthStateCore(state.storage);
  }

  async fetch(request) {
    if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
    const { op, payload } = await request.json();
    const result = await this.core.dispatch(op, payload);
    return new Response(JSON.stringify(result), {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
    });
  }
}

class StateUnavailableError extends Error {
  constructor(message = "Strongly consistent AUTH_STATE Durable Object binding is not configured.") {
    super(message);
    this.status = 503;
  }
}

function getStateClient(env) {
  if (!env?.AUTH_STATE || typeof env.AUTH_STATE.idFromName !== "function") {
    throw new StateUnavailableError();
  }
  const stub = env.AUTH_STATE.get(env.AUTH_STATE.idFromName("singleton"));
  return {
    async call(op, payload) {
      const res = await stub.fetch("https://auth-state.internal/rpc", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ op, payload }),
      });
      return res.json();
    },
  };
}

/* ------------------------------------------------------------------ */
/* Worker Entrypoint                                                  */
/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      if (path === "/healthz") {
        return json({ ok: true, service: "feishu-mcp-worker", ts: new Date().toISOString() });
      }
      if (path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp") {
        return protectedResource(request, env);
      }
      if (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/openid-configuration") {
        return authServerMetadata(request, env);
      }
      if (path === "/register") return await register(request, env);
      if (path === "/authorize") return await authorize(request, url, env);
      if (path === "/oauth/callback") return await callback(request, url, env);
      if (path === "/token") return await token(request, env);
      if (path === "/revoke") return await revoke(request, env);
      if (path === "/status") return await status(request, env);
      if (path === "/admin/reset-binding") return await adminResetBinding(request, env);
      if (path === "/mcp") return await handleMcp(request, env);
      return new Response("feishu-mcp-worker\n", {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        },
      });
    } catch (err) {
      if (err instanceof StateUnavailableError) {
        return oauthError(503, "temporarily_unavailable", err.message);
      }
      throw err;
    }
  },
};

/* ------------------------------------------------------------------ */
/* Origin, Security Headers, HTML Escaping & Bounded Body Reading     */
/* ------------------------------------------------------------------ */

function origin(request, env) {
  const configured = typeof env?.PUBLIC_ORIGIN === "string" ? env.PUBLIC_ORIGIN.trim() : "";
  if (configured) {
    const parsed = new URL(configured);
    if (parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
      return parsed.origin;
    }
  }
  return new URL(request.url).origin;
}

function isLoopbackHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      ...headers,
    },
  });
}

function oauthError(status, error, description, extra = {}) {
  return json(
    {
      error,
      ...(description ? { error_description: description } : {}),
    },
    status,
    extra,
  );
}

function rpcError(id, code, message, status = 200, extra = {}) {
  return json({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status, extra);
}

function html(title, message, status = 200, extraHeaders = {}) {
  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);
  return new Response(
    `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>${safeTitle}</title></head><body style="font:16px/1.6 system-ui;padding:2rem"><h1>${safeTitle}</h1><p>${safeMessage}</p></body></html>`,
    {
      status,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ...extraHeaders,
      },
    },
  );
}

class BodyError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function readBoundedText(request, maxBytes) {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const parsedLen = Number(declared);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new BodyError(413, "BODY_TOO_LARGE", `Request body exceeds ${maxBytes} bytes`);
    }
  }
  const body = request.body;
  if (!body) return "";

  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("body too large");
        throw new BodyError(413, "BODY_TOO_LARGE", `Request body exceeds ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) return "";
  if (chunks.length === 1) return textDecoder.decode(chunks[0]);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return textDecoder.decode(out);
}

/* ------------------------------------------------------------------ */
/* Crypto, Hashing, Constant-Time Comparison & PKCE S256              */
/* ------------------------------------------------------------------ */

async function sha256Bytes(input) {
  const data = typeof input === "string" ? textEncoder.encode(input) : input;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

async function sha256Hex(input) {
  const bytes = await sha256Bytes(input);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += HEX_LUT[bytes[i]];
  }
  return out;
}

async function hashKey(namespace, rawId) {
  return `${namespace}:${await sha256Hex(`${namespace}:${rawId}`)}`;
}

async function timingSafeEqual(a, b, domain = "feishu-mcp:cmp") {
  if (typeof a !== "string" || typeof b !== "string" || a.length === 0 || b.length === 0) {
    return false;
  }
  const [x, y] = await Promise.all([
    sha256Bytes(`${domain}:${a}`),
    sha256Bytes(`${domain}:${b}`),
  ]);
  let diff = 0;
  for (let i = 0; i < x.length; i += 1) diff |= x[i] ^ y[i];
  return diff === 0;
}

function bearer(request) {
  const header = request.headers.get("authorization") || "";
  const m = header.match(/^Bearer\s+([^\s]+)$/i);
  return m ? m[1] : "";
}

function randomToken(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return b64url(buf);
}

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function s256(verifier) {
  return b64url(await sha256Bytes(verifier));
}

async function verifyPkceS256(verifier, challenge) {
  if (typeof verifier !== "string" || typeof challenge !== "string") return false;
  if (!PKCE_VERIFIER_RE.test(verifier) || !PKCE_CHALLENGE_RE.test(challenge)) return false;
  const computed = await s256(verifier);
  return timingSafeEqual(computed, challenge, "feishu-mcp:pkce");
}

/* ------------------------------------------------------------------ */
/* Fail-Closed redirect_uri Allowlist Policy                          */
/* ------------------------------------------------------------------ */

function resolveRedirectPolicy(env) {
  const hasExplicitUris = env && Object.hasOwn(env, "ALLOWED_REDIRECT_URIS") && env.ALLOWED_REDIRECT_URIS !== undefined;
  const exactUris = hasExplicitUris
    ? String(env.ALLOWED_REDIRECT_URIS)
        .split(",")
        .map((u) => u.trim())
        .filter(Boolean)
    : null;

  const hasExplicitHosts = env && Object.hasOwn(env, "ALLOWED_REDIRECT_HOSTS") && env.ALLOWED_REDIRECT_HOSTS !== undefined;
  const allowedHosts = hasExplicitHosts
    ? String(env.ALLOWED_REDIRECT_HOSTS)
        .split(",")
        .map((h) => h.trim().toLowerCase().replace(/^\.+/, ""))
        .filter(Boolean)
    : DEFAULT_ALLOWED_REDIRECT_HOSTS;
  const allowLoopbackHttp = String(env?.ALLOW_LOOPBACK_REDIRECT || "").toLowerCase() === "true";
  return { exactUris, allowedHosts, allowLoopbackHttp };
}

function validateRedirectUri(uri, policy) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048) {
    return { valid: false, reason: "redirect_uri must be a non-empty string" };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(uri)) {
    return { valid: false, reason: "redirect_uri contains control characters or whitespace" };
  }
  if (uri.includes("#")) {
    return { valid: false, reason: "redirect_uri must not contain a fragment" };
  }
  if (uri.includes("\\")) {
    return { valid: false, reason: "redirect_uri must not contain backslashes" };
  }

  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    return { valid: false, reason: "redirect_uri is not a valid URL" };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (DANGEROUS_SCHEMES.has(scheme)) {
    return { valid: false, reason: `forbidden redirect_uri scheme: ${scheme}` };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: "redirect_uri must not contain userinfo" };
  }
  if (parsed.hash) {
    return { valid: false, reason: "redirect_uri must not contain a fragment" };
  }

  // Enforce transport security first (HTTPS on standard port 443, or explicit loopback HTTP)
  let isLoopback = false;
  if (scheme === "http:") {
    if (!(policy.allowLoopbackHttp && isLoopbackHost(parsed.hostname))) {
      return { valid: false, reason: "http redirect_uri is not permitted" };
    }
    isLoopback = true;
  } else if (scheme === "https:") {
    if (parsed.port && parsed.port !== "443") {
      return { valid: false, reason: "non-standard HTTPS port is not permitted" };
    }
    if (!parsed.hostname) return { valid: false, reason: "missing hostname" };
    isLoopback = isLoopbackHost(parsed.hostname);
  } else {
    return { valid: false, reason: `unsupported redirect_uri scheme: ${scheme}` };
  }

  // Exact URI allowlist mode (highest precision; fail-closed if configured empty)
  if (policy.exactUris !== null) {
    if (policy.exactUris.length === 0) {
      return { valid: false, reason: "no allowed redirect URIs configured (fail-closed)" };
    }
    if (!policy.exactUris.includes(uri)) {
      return { valid: false, reason: "redirect_uri is not in ALLOWED_REDIRECT_URIS" };
    }
    return { valid: true, normalized: uri, isLoopback };
  }

  if (scheme === "http:") {
    return { valid: true, normalized: uri, isLoopback: true };
  }

  const host = parsed.hostname.toLowerCase();
  if (!policy.allowedHosts || policy.allowedHosts.length === 0) {
    return { valid: false, reason: "no allowed redirect hosts configured (fail-closed)" };
  }
  const matched = policy.allowedHosts.some((entry) => host === entry || host.endsWith(`.${entry}`));
  if (!matched) {
    return { valid: false, reason: `redirect host "${host}" is not allowed` };
  }
  return { valid: true, normalized: uri, isLoopback };
}

function matchRegisteredRedirectUri(candidate, registeredUris) {
  if (registeredUris.includes(candidate)) return true;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" || !isLoopbackHost(parsed.hostname)) return false;
  const loopback = /^(http:\/\/(?:localhost|127\.0\.0\.1|\[::1\]))(?::\d+)?([/?].*|$)$/i;
  const m = loopback.exec(candidate);
  if (!m) return false;
  return registeredUris.some((uri) => {
    const r = loopback.exec(uri);
    return Boolean(r && r[1] === m[1] && r[2] === m[2]);
  });
}

/* ------------------------------------------------------------------ */
/* Per-Transaction Browser Binding Cookie Helpers                     */
/* ------------------------------------------------------------------ */

async function txCookieName(baseOrigin, pendingId) {
  const tag = (await sha256Hex("tx-cookie-name:" + pendingId)).slice(0, 12);
  const base = `${OAUTH_TX_COOKIE_PREFIX}${tag}`;
  return baseOrigin.startsWith("https://") ? `__Host-${base}` : base;
}

function getCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return null;
}

async function buildTxCookie(baseOrigin, pendingId, value, maxAgeSeconds) {
  const name = await txCookieName(baseOrigin, pendingId);
  const parts = [
    `${name}=${value}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (baseOrigin.startsWith("https://")) parts.push("Secure");
  return parts.join("; ");
}

/* ------------------------------------------------------------------ */
/* Metadata Endpoints                                                 */
/* ------------------------------------------------------------------ */

function protectedResource(request, env) {
  if (request.method !== "GET") {
    return oauthError(405, "invalid_request", "Use GET", { allow: "GET" });
  }
  const o = origin(request, env);
  return json({
    resource: o + "/mcp",
    authorization_servers: [o],
    scopes_supported: SCOPES.split(" "),
    bearer_methods_supported: ["header"],
    resource_name: "Feishu MCP gateway",
  });
}

function authServerMetadata(request, env) {
  if (request.method !== "GET") {
    return oauthError(405, "invalid_request", "Use GET", { allow: "GET" });
  }
  const o = origin(request, env);
  return json({
    issuer: o,
    authorization_endpoint: o + "/authorize",
    token_endpoint: o + "/token",
    registration_endpoint: o + "/register",
    revocation_endpoint: o + "/revoke",
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: SCOPES.split(" "),
    authorization_response_iss_parameter_supported: true,
  });
}

/* ------------------------------------------------------------------ */
/* Dynamic Client Registration (RFC 7591)                             */
/* ------------------------------------------------------------------ */

async function register(request, env) {
  if (request.method !== "POST") {
    return oauthError(405, "invalid_request", "Use POST", { allow: "POST" });
  }
  let body;
  try {
    const raw = await readBoundedText(request, MAX_REGISTER_BODY_BYTES);
    body = JSON.parse(raw);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return oauthError(400, "invalid_client_metadata", "body must be a JSON object");
    }
  } catch (err) {
    if (err instanceof BodyError) {
      return oauthError(err.status, "invalid_client_metadata", err.message);
    }
    return oauthError(400, "invalid_client_metadata", "body must be valid JSON");
  }

  const rawUris = body.redirect_uris;
  if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > 10) {
    return oauthError(400, "invalid_redirect_uri", "redirect_uris must be a non-empty array of at most 10 URIs");
  }

  const policy = resolveRedirectPolicy(env);
  const validatedUris = [];
  for (const uri of rawUris) {
    const check = validateRedirectUri(uri, policy);
    if (!check.valid || !check.normalized) {
      return oauthError(400, "invalid_redirect_uri", check.reason || "redirect_uri rejected by policy");
    }
    validatedUris.push(check.normalized);
  }

  const authMethod = body.token_endpoint_auth_method ?? "none";
  if (authMethod !== "none") {
    return oauthError(400, "invalid_client_metadata", 'Only public clients (token_endpoint_auth_method="none") are supported');
  }

  const clientName =
    typeof body.client_name === "string" && body.client_name.trim()
      ? body.client_name.trim().slice(0, 120)
      : "chatgpt";
  const clientId = "fc_" + randomToken(18);
  const issuedAt = Math.floor(Date.now() / 1000);

  const state = getStateClient(env);
  await state.call("putClient", {
    client_id: clientId,
    ttlSeconds: CLIENT_TTL,
    record: {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: validatedUris,
      created_at: new Date().toISOString(),
      client_id_issued_at: issuedAt,
    },
  });

  return json(
    {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: validatedUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      client_id_issued_at: issuedAt,
    },
    201,
  );
}

/* ------------------------------------------------------------------ */
/* OAuth 2.1 Authorization & Feishu Upstream Callback                 */
/* ------------------------------------------------------------------ */

async function registeredClient(state, env, id, policy) {
  const { client } = await state.call('getClient', { client_id: id });
  // Legacy public DCR IDs came from 16 random bytes. Current registrations use 18.
  if (client || !/^fc_[A-Za-z0-9_-]{22}$/.test(id) || !env.TOKENS) return client;
  const legacy = await env.TOKENS.get('client:' + id, 'json');
  if (legacy?.client_id !== id || !Array.isArray(legacy.redirect_uris) ||
      !legacy.redirect_uris.length || legacy.redirect_uris.length > 10 ||
      !legacy.redirect_uris.every(uri => validateRedirectUri(uri, policy).valid)) return null;
  const created = Date.parse(legacy.created_at);
  const expiresAt = created + CLIENT_TTL * 1000;
  if (!Number.isFinite(created) || created > Date.now() || expiresAt <= Date.now()) return null;
  const imported = await state.call('importClient', {
    record: { client_id: id, redirect_uris: legacy.redirect_uris, created_at: legacy.created_at,
      client_name: typeof legacy.client_name === 'string' ? legacy.client_name.slice(0, 120) : 'chatgpt',
      client_id_issued_at: Math.floor(created / 1000) }, expiresAt,
  });
  return imported.client;
}

async function authorize(request, url, env) {
  if (request.method !== "GET") {
    return oauthError(405, "invalid_request", "Use GET", { allow: "GET" });
  }
  for (const key of ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "resource"]) {
    if (url.searchParams.getAll(key).length > 1) {
      return oauthError(400, "invalid_request", "Duplicate authorization parameter");
    }
  }

  const clientId = url.searchParams.get("client_id") || "";
  const redirectUri = url.searchParams.get("redirect_uri") || "";
  const stateParam = url.searchParams.get("state") || "";
  const challenge = url.searchParams.get("code_challenge") || "";
  const method = url.searchParams.get("code_challenge_method") || "";
  const responseType = url.searchParams.get("response_type") || "";
  const rawResource = url.searchParams.get("resource");

  if (responseType !== "code") return oauthError(400, "unsupported_response_type", 'Only response_type="code" is supported');
  if (!clientId) return oauthError(400, "invalid_client", "Missing client_id");

  const stateClient = getStateClient(env);
  const policy = resolveRedirectPolicy(env);
  const client = await registeredClient(stateClient, env, clientId, policy);
  if (!client || !Array.isArray(client.redirect_uris)) {
    return oauthError(400, "invalid_client", "Unknown or expired client_id");
  }

  const redirectCheck = validateRedirectUri(redirectUri, policy);
  if (!redirectCheck.valid || !redirectCheck.normalized) {
    return oauthError(400, "invalid_redirect_uri", redirectCheck.reason || "redirect_uri is not allowed");
  }
  if (!matchRegisteredRedirectUri(redirectCheck.normalized, client.redirect_uris)) {
    return oauthError(400, "invalid_redirect_uri", "redirect_uri does not match client registration");
  }

  // OAuth 2.1 mandatory PKCE S256
  if (method !== "S256" || !PKCE_CHALLENGE_RE.test(challenge)) {
    return oauthError(400, "invalid_request", "PKCE with code_challenge_method=S256 and a valid code_challenge is required");
  }

  const baseOrigin = origin(request, env);
  const resourceUrl = baseOrigin + "/mcp";
  if (rawResource && rawResource.trim() !== resourceUrl && rawResource.trim() !== baseOrigin) {
    return oauthError(400, "invalid_target", "Requested resource indicator does not match this server");
  }

  const pendingId = randomToken(24);
  const browserBinding = randomToken(24);
  const pendingKey = await hashKey("pending", pendingId);
  await stateClient.call("putPending", {
    key: pendingKey,
    ttlSeconds: PENDING_TTL,
    record: {
      client_id: clientId,
      redirect_uri: redirectCheck.normalized,
      state: stateParam,
      code_challenge: challenge,
      browser_binding: browserBinding,
      resource: resourceUrl,
      created_at: Date.now(),
    },
  });

  const target = new URL(FEISHU_AUTHORIZE);
  target.searchParams.set("client_id", env.FEISHU_APP_ID);
  target.searchParams.set("redirect_uri", baseOrigin + "/oauth/callback");
  target.searchParams.set("response_type", "code");
  target.searchParams.set("scope", SCOPES);
  target.searchParams.set("state", pendingId);

  return new Response(null, {
    status: 302,
    headers: {
      location: target.toString(),
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "set-cookie": await buildTxCookie(baseOrigin, pendingId, browserBinding, PENDING_TTL),
    },
  });
}

class UpstreamError extends Error {
  constructor(publicCode, detail) {
    super(detail || publicCode);
    this.publicCode = publicCode;
  }
}

function safeNumericUpstreamCode(code) {
  if (typeof code === "number" && Number.isInteger(code) && code > 0 && code <= 999999999) {
    return String(code);
  }
  if (typeof code === "string" && /^[0-9]{1,9}$/.test(code)) {
    return code;
  }
  return "upstream_error";
}

async function fetchFeishuOwnerSubject(accessToken) {
  const res = await fetch(FEISHU_USER_INFO, {
    method: "GET",
    headers: {
      authorization: "Bearer " + accessToken,
      accept: "application/json",
    },
  });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new UpstreamError("feishu_userinfo_non_json");
  }
  const data = body?.data && typeof body.data === "object" ? body.data : body;
  const code = body?.code ?? data?.code ?? 0;
  if (!res.ok || (code !== 0 && code !== undefined && code !== null)) {
    throw new UpstreamError("feishu_userinfo_" + safeNumericUpstreamCode(code));
  }
  const openId = typeof data.open_id === "string" && data.open_id.trim() ? data.open_id.trim() : null;
  const rawIdentity = openId || data.union_id || data.user_id;
  if (typeof rawIdentity !== "string" || !rawIdentity.trim()) {
    throw new UpstreamError("feishu_userinfo_missing_id");
  }
  const subjectHash = (await sha256Hex("feishu-owner:" + rawIdentity.trim())).slice(0, 32);
  return {
    openId,
    subject: "feishu:" + subjectHash,
    label: typeof data.name === "string" && data.name.trim() ? data.name.trim().slice(0, 64) : "feishu-owner",
  };
}

function resolveAllowedOwnerOpenIds(env) {
  if (!env || !Object.hasOwn(env, "FEISHU_ALLOWED_OWNER_OPEN_IDS") || !env.FEISHU_ALLOWED_OWNER_OPEN_IDS) {
    return [];
  }
  return String(env.FEISHU_ALLOWED_OWNER_OPEN_IDS)
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean);
}

async function cleanupLegacyKvToken(env) {
  if (!env?.TOKENS || typeof env.TOKENS.delete !== "function") {
    return { cleaned: true, skipped: true };
  }
  try {
    await env.TOKENS.delete(LEGACY_KV_TOKEN);
    return { cleaned: true, skipped: false };
  } catch {
    return { cleaned: false, skipped: false };
  }
}

async function callback(request, url, env) {
  if (request.method !== "GET") {
    return html("授权失败", "请求方法不受支持。", 405, { allow: "GET" });
  }
  const baseOrigin = origin(request, env);
  const code = url.searchParams.get("code") || "";
  const pendingId = url.searchParams.get("state") || "";
  if (!code || !pendingId) {
    return html("授权失败", "缺少必要的授权参数，请回到 ChatGPT 重新发起连接。", 400);
  }

  const stateClient = getStateClient(env);
  const pendingKey = await hashKey("pending", pendingId);

  // 1. Read pending transaction WITHOUT deleting yet, so spoofed/CSRF requests cannot destroy a legitimate user's pending login.
  const { pending } = await stateClient.call("getPending", { key: pendingKey });
  if (!pending) {
    return html("授权失败", "授权会话已过期或已被使用，请回到 ChatGPT 重新发起连接。", 400);
  }

  // 2. Verify per-transaction browser-binding cookie BEFORE consuming pending state
  const cookieName = await txCookieName(baseOrigin, pendingId);
  const presentedCookie = getCookie(request, cookieName) || "";
  const cookieOk = await timingSafeEqual(presentedCookie, pending.browser_binding || "", "feishu-mcp:tx-cookie");
  if (!cookieOk) {
    return html("授权失败", "浏览器会话校验失败（CSRF 保护），请在同一浏览器中回到 ChatGPT 重新发起连接。", 403);
  }

  const clearCookie = await buildTxCookie(baseOrigin, pendingId, "", 0);

  // 3. Re-validate redirect_uri against current policy before consuming or exchanging
  const policy = resolveRedirectPolicy(env);
  const redirectRecheck = validateRedirectUri(pending.redirect_uri, policy);
  if (!redirectRecheck.valid || !redirectRecheck.normalized) {
    await stateClient.call("consumePending", { key: pendingKey });
    return html("授权失败", "回调地址不再符合当前服务器策略，请联系管理员。", 400, { "set-cookie": clearCookie });
  }

  // 4. Atomically consume the verified pending transaction (prevents parallel callback replay)
  const consumed = await stateClient.call("consumePending", { key: pendingKey });
  if (!consumed.ok) {
    return html("授权失败", "授权会话已过期或已被使用，请回到 ChatGPT 重新发起连接。", 400, { "set-cookie": clearCookie });
  }

  let feishuToken;
  let owner;
  try {
    feishuToken = await exchange({
      grant_type: "authorization_code",
      client_id: env.FEISHU_APP_ID,
      client_secret: env.FEISHU_APP_SECRET,
      code,
      redirect_uri: baseOrigin + "/oauth/callback",
    });
    owner = await fetchFeishuOwnerSubject(feishuToken.access_token);
  } catch (err) {
    const publicCode = err instanceof UpstreamError ? err.publicCode : "upstream_auth_failed";
    return html("授权失败", `飞书授权校验失败（错误码：${publicCode}），请稍后重试。`, 400, { "set-cookie": clearCookie });
  }

  const grantId = "gr_" + randomToken(16);
  const authCode = "ac_" + randomToken(24);
  const codeKey = await hashKey("code", authCode);

  const bindRes = await stateClient.call("bindOwnerAndIssueCode", {
    owner,
    feishuToken,
    allowedOpenIds: resolveAllowedOwnerOpenIds(env),
    grantId,
    codeKey,
    codeTtlSeconds: AUTH_CODE_TTL,
    codeRecord: {
      client_id: pending.client_id,
      redirect_uri: redirectRecheck.normalized,
      code_challenge: pending.code_challenge,
      resource: pending.resource || baseOrigin + "/mcp",
      created_at: Date.now(),
    },
  });

  if (!bindRes.ok) {
    const msg =
      bindRes.error === "owner_locked"
        ? "此网关已绑定其他飞书账号。如需更换绑定账号，请由管理员先执行 /admin/reset-binding。"
        : "当前飞书账号不在允许绑定的管理员名单内。";
    return html("授权被拒绝", msg, bindRes.status || 403, { "set-cookie": clearCookie });
  }

  // Clean up legacy pre-hardening singleton KV token key if present; fail visibly if cleanup fails
  const kvCleanup = await cleanupLegacyKvToken(env);
  if (!kvCleanup.cleaned) {
    return html(
      "清理旧凭据失败",
      "新绑定已写入，但旧 KV 遗留凭据清理失败。请管理员调用 POST /admin/reset-binding 重试清理后再重新授权。",
      500,
      { "set-cookie": clearCookie },
    );
  }

  const back = new URL(redirectRecheck.normalized);
  back.searchParams.set("code", authCode);
  if (pending.state) back.searchParams.set("state", pending.state);
  back.searchParams.set("iss", baseOrigin);

  return new Response(null, {
    status: 302,
    headers: {
      location: back.toString(),
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "set-cookie": clearCookie,
    },
  });
}

/* ------------------------------------------------------------------ */
/* Token Endpoint & Revocation (OAuth 2.1 + RFC 7009)                 */
/* ------------------------------------------------------------------ */

async function parseTokenParams(request) {
  const raw = await readBoundedText(request, MAX_TOKEN_BODY_BYTES);
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new BodyError(400, "INVALID_JSON", "Malformed JSON body");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new BodyError(400, "INVALID_JSON", "Body must be a JSON object");
    }
    const out = Object.create(null);
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string") out[k] = v;
    }
    return out;
  }
  const sp = new URLSearchParams(raw);
  const out = Object.create(null);
  for (const [k, v] of sp.entries()) {
    if (Object.hasOwn(out, k)) {
      throw new BodyError(400, "INVALID_FORM", "Duplicate form parameter");
    }
    out[k] = v;
  }
  return out;
}

async function token(request, env) {
  if (request.method !== "POST") {
    return oauthError(405, "invalid_request", "Use POST", { allow: "POST" });
  }
  let params;
  try {
    params = await parseTokenParams(request);
  } catch (err) {
    if (err instanceof BodyError) {
      return oauthError(err.status, "invalid_request", err.message);
    }
    return oauthError(400, "invalid_request", "Malformed token request body");
  }

  const baseOrigin = origin(request, env);
  const resourceUrl = baseOrigin + "/mcp";
  const grantType = params.grant_type || "";
  const stateClient = getStateClient(env);

  if (grantType === "authorization_code") {
    const code = params.code || "";
    const clientId = params.client_id || "";
    const redirectUri = params.redirect_uri || "";
    const verifier = params.code_verifier || "";
    const requestedResource = params.resource;

    if (!code || !clientId || !redirectUri || !verifier) {
      return oauthError(400, "invalid_request", "code, client_id, redirect_uri, and code_verifier are all required");
    }

    const codeKey = await hashKey("code", code);
    const res = await stateClient.call("consumeAuthCodeAndIssue", {
      codeKey,
      clientId,
      redirectUri,
      requestedResource,
      expectedResourceUrl: resourceUrl,
      verifier,
      issuer: baseOrigin,
    });
    if (!res.ok) {
      return oauthError(400, res.error || "invalid_grant", res.description);
    }
    return json(res.tokens, 200);
  }

  if (grantType === "refresh_token") {
    const refreshToken = params.refresh_token || "";
    const clientId = params.client_id || "";
    if (!refreshToken || !clientId) {
      return oauthError(400, "invalid_request", "refresh_token and client_id are required");
    }

    const rtKey = await hashKey("refresh", refreshToken);
    const res = await stateClient.call("rotateRefreshToken", {
      rtKey,
      clientId,
      issuer: baseOrigin,
      audience: resourceUrl,
    });
    if (!res.ok) {
      return oauthError(400, res.error || "invalid_grant", res.description);
    }
    return json(res.tokens, 200);
  }

  return oauthError(400, "unsupported_grant_type", "Unsupported grant_type");
}

async function revoke(request, env) {
  if (request.method !== "POST") {
    return oauthError(405, "invalid_request", "Use POST", { allow: "POST" });
  }
  let params;
  try {
    params = await parseTokenParams(request);
  } catch (err) {
    if (err instanceof BodyError) {
      return oauthError(err.status, "invalid_request", err.message);
    }
    return oauthError(400, "invalid_request", "Malformed revocation request");
  }
  const rawToken = params.token || "";
  if (!rawToken) return oauthError(400, "invalid_request", "token parameter is required");

  const baseOrigin = origin(request, env);
  const tokenKeys = await Promise.all([
    hashKey("token", rawToken),
    hashKey("refresh", rawToken),
  ]);
  const stateClient = getStateClient(env);
  await stateClient.call("revokeToken", {
    tokenKeys,
    issuer: baseOrigin,
    clientId: params.client_id || null,
  });
  return json({ revoked: true }, 200);
}

/* ------------------------------------------------------------------ */
/* Upstream Feishu OAuth Token Exchange                               */
/* ------------------------------------------------------------------ */

async function exchange(payload) {
  const res = await fetch(TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8" },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new UpstreamError("feishu_token_non_json_" + res.status);
  }
  const data = body.data && typeof body.data === "object" ? body.data : body;
  const code = body.code ?? data.code ?? 0;
  if (!res.ok || (code !== 0 && code !== undefined && code !== null)) {
    throw new UpstreamError("feishu_token_" + safeNumericUpstreamCode(code));
  }
  if (!data.access_token) throw new UpstreamError("feishu_token_missing_access_token");
  return data;
}

/* ------------------------------------------------------------------ */
/* Admin & Diagnostic Endpoints (/status, /admin/reset-binding)       */
/* ------------------------------------------------------------------ */

async function status(request, env) {
  if (request.method !== "GET") {
    return new Response("method not allowed\n", { status: 405, headers: { allow: "GET", "cache-control": "no-store" } });
  }
  if (!(await timingSafeEqual(bearer(request), env.MCP_API_KEY || "", "feishu-mcp:api-key"))) {
    return new Response("unauthorized\n", { status: 401, headers: { "cache-control": "no-store" } });
  }
  const stateClient = getStateClient(env);
  const res = await stateClient.call("getStatus", {});
  if (!res.authorized) return json({ ok: false, authorized: false });
  return json({
    ok: true,
    authorized: true,
    subject: res.subject,
    accessTokenExpiresInSeconds: res.accessTokenExpiresInSeconds,
    refreshTokenPresent: res.refreshTokenPresent,
    refreshTokenExpiresInSeconds: res.refreshTokenExpiresInSeconds,
    updatedAt: res.updatedAt,
  });
}

async function adminResetBinding(request, env) {
  if (request.method !== "POST") {
    return new Response("method not allowed\n", { status: 405, headers: { allow: "POST", "cache-control": "no-store" } });
  }
  if (!(await timingSafeEqual(bearer(request), env.MCP_API_KEY || "", "feishu-mcp:api-key"))) {
    return new Response("unauthorized\n", { status: 401, headers: { "cache-control": "no-store" } });
  }
  const stateClient = getStateClient(env);
  const res = await stateClient.call("resetBinding", {});
  const kvCleanup = await cleanupLegacyKvToken(env);
  if (!kvCleanup.cleaned) {
    return json(
      {
        ok: false,
        reset: true,
        hadBinding: Boolean(res.hadBinding),
        legacyKvCleaned: false,
        error: "legacy_kv_cleanup_failed",
      },
      500,
    );
  }
  return json({
    ok: true,
    reset: true,
    hadBinding: Boolean(res.hadBinding),
    legacyKvCleaned: true,
  });
}

/* ------------------------------------------------------------------ */
/* Protected MCP Streaming Proxy (/mcp)                               */
/* ------------------------------------------------------------------ */

async function handleMcp(request, env) {
  const baseOrigin = origin(request, env);
  const resourceUrl = baseOrigin + "/mcp";
  const browserOrigin = request.headers.get("origin");
  if (browserOrigin !== null && browserOrigin !== baseOrigin) {
    return new Response("Origin is not permitted.\n", {
      status: 403,
      headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
    });
  }

  const key = bearer(request);
  const wwwAuthenticate = `Bearer resource_metadata="${baseOrigin}/.well-known/oauth-protected-resource/mcp"`;
  if (!key) {
    return new Response("unauthorized\n", {
      status: 401,
      headers: { "cache-control": "no-store", "x-content-type-options": "nosniff", "www-authenticate": wwwAuthenticate },
    });
  }

  const allowStaticApiKey =
    String(env.ALLOW_STATIC_API_KEY_ON_MCP || "").toLowerCase() === "true" &&
    (await timingSafeEqual(key, env.MCP_API_KEY || "", "feishu-mcp:api-key"));

  const stateClient = getStateClient(env);
  const atKey = allowStaticApiKey ? null : await hashKey("token", key);
  const authCheck = await stateClient.call("verifyAccessAndGetUat", {
    atKey,
    issuer: baseOrigin,
    audience: resourceUrl,
    allowStaticApiKey,
  });

  if (!authCheck.ok) {
    return new Response("unauthorized\n", {
      status: 401,
      headers: { "cache-control": "no-store", "x-content-type-options": "nosniff", "www-authenticate": wwwAuthenticate },
    });
  }

  if (request.method !== "POST") {
    return new Response("method not allowed\n", {
      status: 405,
      headers: { allow: "POST", "cache-control": "no-store" },
    });
  }

  let raw;
  try {
    raw = await readBoundedText(request, MAX_MCP_BODY_BYTES);
  } catch (err) {
    if (err instanceof BodyError && err.code === "BODY_TOO_LARGE") {
      return rpcError(null, -32600, err.message, 413);
    }
    return rpcError(null, -32700, "parse error");
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return rpcError(null, -32700, "parse error");
  }

  if (parsed?.jsonrpc !== '2.0' || typeof parsed.method !== 'string' ||
      (parsed.params !== undefined && (!parsed.params || typeof parsed.params !== 'object' || Array.isArray(parsed.params)))) {
    return rpcError(parsed?.id, -32600, 'Expected one JSON-RPC request.');
  }

  let uat;
  if (authCheck.needsRefresh) {
    let refreshed;
    try {
      refreshed = await exchange({
        grant_type: "refresh_token",
        client_id: env.FEISHU_APP_ID,
        client_secret: env.FEISHU_APP_SECRET,
        refresh_token: authCheck.refreshToken,
      });
    } catch (err) {
      const code = err instanceof UpstreamError ? err.publicCode : "upstream_refresh_failed";
      return rpcError(parsed?.id, -32001, `Upstream Feishu token refresh failed (${code}).`);
    }

    // Atomically commit refreshed UAT if epoch still matches AND re-verify caller's token & grant
    const commitRes = await stateClient.call("commitRefreshedUat", {
      subject: authCheck.subject,
      expectedEpoch: authCheck.bindingEpoch,
      refreshed,
      atKey,
      issuer: baseOrigin,
      audience: resourceUrl,
      allowStaticApiKey,
    });
    if (!commitRes.ok) {
      return rpcError(parsed?.id, -32001, "Authorization revoked or upstream binding superseded; re-authorize.", 401, {
        "www-authenticate": wwwAuthenticate,
      });
    }
    uat = commitRes.uat;
  } else {
    // Re-verify token, grant, and binding right before forwarding (closes revocation window during body read)
    const finalAuth = await stateClient.call("verifyAccessAndGetUat", {
      atKey,
      issuer: baseOrigin,
      audience: resourceUrl,
      allowStaticApiKey,
    });
    if (!finalAuth.ok || !finalAuth.uat) {
      return rpcError(parsed?.id, -32001, "Authorization revoked or expired; re-authorize.", 401, {
        "www-authenticate": wwwAuthenticate,
      });
    }
    uat = finalAuth.uat;
  }

  const permitted = allowedTools(env.LARK_ALLOWED_TOOLS);
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    accept: "application/json, text/event-stream",
    "x-lark-mcp-uat": uat,
  });
  const sessionId = request.headers.get("mcp-session-id");
  if (sessionId) headers.set("mcp-session-id", sessionId);
  const protocolVersion = request.headers.get("mcp-protocol-version");
  if (protocolVersion) headers.set("mcp-protocol-version", protocolVersion);

  // Every network round trip after discovery rechecks the same grant and owner epoch.
  let firstRequest = true;
  async function checkAccess() {
    if (firstRequest) { firstRequest = false; return; }
    const current = await stateClient.call('verifyAccessAndGetUat', {
      atKey, issuer: baseOrigin, audience: resourceUrl, allowStaticApiKey,
    });
    if (!current.ok || !current.uat || current.subject !== authCheck.subject || current.bindingEpoch !== authCheck.bindingEpoch) {
      throw rpcError(parsed.id, -32001, 'Authorization changed; re-authorize.', 401, { 'www-authenticate': wwwAuthenticate });
    }
    headers.set('x-lark-mcp-uat', current.uat);
  }
  async function send(message, names, catalogOnly = false) {
    await checkAccess();
    headers.set('x-lark-mcp-allowed-tools', names.join(','));
    const response = await forwardMcp(message === parsed ? raw : JSON.stringify(message), headers, catalogOnly);
    const session = response.headers.get('mcp-session-id');
    if (session) headers.set('mcp-session-id', session);
    return response;
  }
  if (parsed.method === 'tools/list' || parsed.method === 'tools/call') {
    if (typeof parsed.id !== 'number' && typeof parsed.id !== 'string') return rpcError(null, -32600, 'Request id required.');
    const botTools = createBotToolsHandler({
      env,
      subject: authCheck.subject,
      uat,
      getBotChatId: async () => (await stateClient.call("getBotChatId", { subject: authCheck.subject }))?.chatId || null,
      setBotChatId: async (chatId) => { await stateClient.call("setBotChatId", { subject: authCheck.subject, chatId }); },
    });
    return routeTools(parsed, permitted, send, checkAccess, protocolVersion, botTools);
  }
  if (!['initialize', 'notifications/initialized', 'notifications/cancelled', 'ping'].includes(parsed.method)) {
    return rpcError(parsed.id, -32601, 'Method not supported.');
  }
  return send(parsed, parsed.method === 'initialize' ? permitted : []);
}

async function forwardMcp(raw, headers, catalogOnly) {
  let upstream;
  try {
    upstream = await fetch(UPSTREAM, {
      method: "POST",
      headers,
      body: raw,
      redirect: "manual",
      ...(catalogOnly && { signal: AbortSignal.timeout(15000) }),
    });
  } catch {
    return rpcError(JSON.parse(raw).id, -32002, "Upstream Feishu MCP service unavailable.", 502);
  }

  const out = new Headers();
  const contentType = upstream.headers.get("content-type");
  if (contentType) out.set("content-type", contentType);
  const upstreamSession = upstream.headers.get("mcp-session-id");
  if (upstreamSession) out.set("mcp-session-id", upstreamSession);
  const upstreamProtocol = upstream.headers.get("mcp-protocol-version");
  if (upstreamProtocol) out.set("mcp-protocol-version", upstreamProtocol);
  out.set("cache-control", "no-store");
  out.set("x-content-type-options", "nosniff");
  return new Response(upstream.body, { status: upstream.status, headers: out });
}
