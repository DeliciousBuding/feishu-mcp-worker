/**
 * Native Feishu Bot MCP tools (Tenant Access Token / TAT).
 *
 * Allows ChatGPT to:
 * 1. Send messages to the bound owner as the "ChatGPT 飞书助手" bot (`send_bot_message`).
 * 2. Read recent messages/replies in the owner <-> bot P2P chat (`read_bot_replies`),
 *    bounded to max 30 items per call, without needing webhook events or extra KV writes.
 *
 * Security invariants:
 * - Always resolves the bound owner's open_id via the verified Feishu UAT (never accepts
 *   arbitrary recipient IDs from the model).
 * - Caches tenant_access_token and owner open_id in isolate memory only (bounded TTL).
 */

const FEISHU_TENANT_TOKEN_URL = "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal";
const FEISHU_USER_INFO_URL = "https://open.feishu.cn/open-apis/authen/v1/user_info";
const FEISHU_MESSAGES_URL = "https://open.feishu.cn/open-apis/im/v1/messages";

const TAT_SKEW_MS = 120_000;
const MAX_TEXT_CHARS = 8000;
const DEFAULT_LIMIT = 10;
const MAX_LIMIT = 30;

let cachedTat = null; // { appId, token, expMs }
const cachedOpenIds = new Map(); // subject -> { openId, expMs }

export function resetBotToolCaches() {
  cachedTat = null;
  cachedOpenIds.clear();
}

export const BOT_TOOL_DEFS = [
  {
    name: "send_bot_message",
    description: "以「ChatGPT 飞书助手」机器人身份给当前已授权的本人发送飞书私聊消息（支持 markdown 卡片或纯文本）。发送后自动记住单聊会话 ID 以便后续读取回复。",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", minLength: 1, maxLength: MAX_TEXT_CHARS, description: "要发送的消息内容" },
        title: { type: "string", maxLength: 120, description: "可选卡片标题（仅 markdown 模式生效）" },
        format: { type: "string", enum: ["markdown", "text"], description: "消息格式，默认 markdown" },
      },
      required: ["content"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "read_bot_replies",
    description: "读取当前已授权的本人与「ChatGPT 飞书助手」机器人单聊中的最近消息（含你的回复与机器人发过的消息），默认 10 条、最多 30 条。",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: MAX_LIMIT, description: "返回最近消息条数，默认 10，最大 30" },
        chat_id: { type: "string", minLength: 1, maxLength: 128, description: "可选单聊 chat_id；省略时自动使用已记住的机器人单聊会话" },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
];

async function fetchJson(fetchImpl, url, init) {
  const res = await fetchImpl(url, init);
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`Feishu API returned non-JSON (HTTP ${res.status})`);
  }
  const code = body?.code ?? 0;
  if (!res.ok || code !== 0) {
    const msg = body?.msg || `HTTP ${res.status}`;
    throw new Error(`Feishu API error ${code}: ${msg}`);
  }
  return body;
}

async function getTenantAccessToken(env, fetchImpl) {
  const now = Date.now();
  if (cachedTat && cachedTat.appId === env.FEISHU_APP_ID && cachedTat.expMs > now + TAT_SKEW_MS) {
    return cachedTat.token;
  }
  const body = await fetchJson(fetchImpl, FEISHU_TENANT_TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8" },
    body: JSON.stringify({ app_id: env.FEISHU_APP_ID, app_secret: env.FEISHU_APP_SECRET }),
    signal: AbortSignal.timeout(10_000),
  });
  const token = body.tenant_access_token;
  const expireSec = Number(body.expire) || 7200;
  if (!token) throw new Error("Feishu tenant_access_token missing in response");
  cachedTat = { appId: env.FEISHU_APP_ID, token, expMs: now + expireSec * 1000 };
  return token;
}

async function resolveOwnerOpenId(subject, uat, fetchImpl) {
  const now = Date.now();
  const hit = cachedOpenIds.get(subject);
  if (hit && hit.expMs > now) return hit.openId;
  const body = await fetchJson(fetchImpl, FEISHU_USER_INFO_URL, {
    method: "GET",
    headers: { authorization: "Bearer " + uat, accept: "application/json" },
    signal: AbortSignal.timeout(10_000),
  });
  const openId = body?.data?.open_id;
  if (typeof openId !== "string" || !openId.trim()) {
    throw new Error("Could not resolve bound owner open_id from Feishu user_info");
  }
  cachedOpenIds.set(subject, { openId: openId.trim(), expMs: now + 30 * 60_000 });
  return openId.trim();
}

function buildMessagePayload(content, title, format) {
  if (format === "text") {
    return {
      msg_type: "text",
      content: JSON.stringify({ text: content }),
    };
  }
  const card = {
    schema: "2.0",
    body: {
      elements: [{ tag: "markdown", content }],
    },
  };
  if (title && title.trim()) {
    card.header = {
      title: { tag: "plain_text", content: title.trim() },
      template: "blue",
    };
  }
  return {
    msg_type: "interactive",
    content: JSON.stringify(card),
  };
}

function parseFeishuMessageText(item) {
  const msgType = item?.msg_type || "unknown";
  const raw = item?.body?.content;
  if (typeof raw !== "string") return `[${msgType}]`;
  try {
    const parsed = JSON.parse(raw);
    if (msgType === "text" && typeof parsed.text === "string") return parsed.text;
    if (msgType === "post" && parsed.content) {
      const lines = [];
      if (parsed.title) lines.push(parsed.title);
      for (const para of parsed.content) {
        if (!Array.isArray(para)) continue;
        lines.push(para.map(el => el.text || (el.tag === "img" ? "[图片]" : "")).join(""));
      }
      return lines.join("\n").trim() || "[富文本]";
    }
    if (msgType === "interactive") {
      if (parsed.title) return `[卡片] ${parsed.title}`;
      const elText = parsed?.body?.elements?.map(e => e.content || "").filter(Boolean).join("\n");
      return elText || "[卡片消息]";
    }
    return `[${msgType}] ${raw.slice(0, 200)}`;
  } catch {
    return raw.slice(0, 200);
  }
}

export function createBotToolsHandler({ env, subject, uat, getBotChatId, setBotChatId, fetchImpl = fetch }) {
  if (!env?.FEISHU_APP_ID || !env?.FEISHU_APP_SECRET) return null;
  let defs = BOT_TOOL_DEFS;
  if (env.LARK_ALLOWED_TOOLS !== undefined) {
    const enabled = new Set(String(env.LARK_ALLOWED_TOOLS).split(",").map(s => s.trim()));
    defs = BOT_TOOL_DEFS.filter(t => enabled.has(t.name));
    if (!defs.length) return null;
  }

  return {
    defs,
    async call(name, args) {
      if (name === "send_bot_message") {
        const content = typeof args?.content === "string" ? args.content.trim() : "";
        if (!content || content.length > MAX_TEXT_CHARS) {
          return { invalid: `content is required (1..${MAX_TEXT_CHARS} chars).` };
        }
        const format = args?.format === "text" ? "text" : "markdown";
        const title = typeof args?.title === "string" ? args.title.slice(0, 120) : "";

        const [tat, openId] = await Promise.all([
          getTenantAccessToken(env, fetchImpl),
          resolveOwnerOpenId(subject, uat, fetchImpl),
        ]);
        const payload = buildMessagePayload(content, title, format);
        const res = await fetchJson(fetchImpl, `${FEISHU_MESSAGES_URL}?receive_id_type=open_id`, {
          method: "POST",
          headers: {
            authorization: "Bearer " + tat,
            "content-type": "application/json; charset=utf-8",
          },
          body: JSON.stringify({ receive_id: openId, ...payload }),
          signal: AbortSignal.timeout(12_000),
        });
        const chatId = res?.data?.chat_id || null;
        const messageId = res?.data?.message_id || null;
        if (chatId && setBotChatId) {
          await setBotChatId(chatId);
        }
        return {
          result: {
            ok: true,
            message_id: messageId,
            chat_id: chatId,
            format,
          },
        };
      }

      if (name === "read_bot_replies") {
        let limit = DEFAULT_LIMIT;
        if (args?.limit !== undefined) {
          if (!Number.isInteger(args.limit) || args.limit < 1 || args.limit > MAX_LIMIT) {
            return { invalid: `limit must be an integer between 1 and ${MAX_LIMIT}.` };
          }
          limit = args.limit;
        }
        let chatId = typeof args?.chat_id === "string" && args.chat_id.trim() ? args.chat_id.trim() : null;
        if (!chatId && getBotChatId) {
          chatId = await getBotChatId();
        }
        if (!chatId) {
          return {
            result: {
              ok: false,
              reason: "no_bot_chat_recorded",
              hint: "尚未记录机器人单聊 chat_id；请先调用一次 send_bot_message 或传入 chat_id。",
            },
          };
        }
        const tat = await getTenantAccessToken(env, fetchImpl);
        const query = new URLSearchParams({
          container_id_type: "chat",
          container_id: chatId,
          sort_type: "ByCreateTimeDesc",
          page_size: String(limit),
        });
        const res = await fetchJson(fetchImpl, `${FEISHU_MESSAGES_URL}?${query.toString()}`, {
          method: "GET",
          headers: { authorization: "Bearer " + tat, accept: "application/json" },
          signal: AbortSignal.timeout(12_000),
        });
        const items = Array.isArray(res?.data?.items) ? res.data.items : [];
        const messages = items
          .filter(it => !it.deleted)
          .map(it => ({
            message_id: it.message_id,
            sender_type: it.sender?.sender_type || "unknown",
            created_at: it.create_time ? new Date(Number(it.create_time)).toISOString() : null,
            msg_type: it.msg_type,
            text: parseFeishuMessageText(it),
          }))
          .reverse();
        return {
          result: {
            ok: true,
            chat_id: chatId,
            count: messages.length,
            messages,
          },
        };
      }

      return null;
    },
  };
}
