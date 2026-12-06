import assert from "node:assert/strict";
import test from "node:test";
import { createBotToolsHandler, resetBotToolCaches } from "../src/bot-tools.js";

function makeFetchMock(routes) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, method: init.method || "GET", body: init.body ? JSON.parse(init.body) : null });
    for (const [prefix, handler] of routes) {
      if (u.startsWith(prefix)) {
        const data = typeof handler === "function" ? handler(u, init) : handler;
        return new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } });
      }
    }
    return new Response(JSON.stringify({ code: 404, msg: "unmocked " + u }), { status: 404 });
  };
  return { fetchImpl, calls };
}

test("send_bot_message sends markdown card to bound owner open_id and records chat_id", async () => {
  resetBotToolCaches();
  let savedChatId = null;
  const { fetchImpl, calls } = makeFetchMock([
    ["https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", { code: 0, tenant_access_token: "t-mock-1", expire: 7200 }],
    ["https://open.feishu.cn/open-apis/authen/v1/user_info", { code: 0, data: { open_id: "ou_owner_123" } }],
    ["https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=open_id", { code: 0, data: { message_id: "om_1", chat_id: "oc_p2p_99" } }],
  ]);

  const handler = createBotToolsHandler({
    env: { FEISHU_APP_ID: "cli_test", FEISHU_APP_SECRET: "sec_test" },
    subject: "sub_1",
    uat: "u-mock",
    getBotChatId: async () => savedChatId,
    setBotChatId: async (cid) => { savedChatId = cid; },
    fetchImpl,
  });

  const out = await handler.call("send_bot_message", { content: "hello **world**", title: "日报" });
  assert.equal(out.result.ok, true);
  assert.equal(out.result.message_id, "om_1");
  assert.equal(out.result.chat_id, "oc_p2p_99");
  assert.equal(savedChatId, "oc_p2p_99");

  const sendCall = calls.find(c => c.url.includes("receive_id_type=open_id"));
  assert.equal(sendCall.body.receive_id, "ou_owner_123");
  assert.equal(sendCall.body.msg_type, "interactive");
});

test("read_bot_replies reads bounded history in chronological order using cached chat_id", async () => {
  resetBotToolCaches();
  const { fetchImpl, calls } = makeFetchMock([
    ["https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", { code: 0, tenant_access_token: "t-mock-2", expire: 7200 }],
    ["https://open.feishu.cn/open-apis/im/v1/messages?", {
      code: 0,
      data: {
        items: [
          { message_id: "om_2", msg_type: "text", create_time: "1733472060000", sender: { sender_type: "user" }, body: { content: JSON.stringify({ text: "收到，帮我改一下" }) } },
          { message_id: "om_1", msg_type: "text", create_time: "1733472000000", sender: { sender_type: "app" }, body: { content: JSON.stringify({ text: "日报已发" }) } },
        ],
      },
    }],
  ]);

  const handler = createBotToolsHandler({
    env: { FEISHU_APP_ID: "cli_test", FEISHU_APP_SECRET: "sec_test" },
    subject: "sub_1",
    uat: "u-mock",
    getBotChatId: async () => "oc_p2p_99",
    setBotChatId: async () => {},
    fetchImpl,
  });

  const out = await handler.call("read_bot_replies", { limit: 5 });
  assert.equal(out.result.ok, true);
  assert.equal(out.result.count, 2);
  assert.equal(out.result.messages[0].message_id, "om_1");
  assert.equal(out.result.messages[1].text, "收到，帮我改一下");

  const invalid = await handler.call("read_bot_replies", { limit: 100 });
  assert.ok(invalid.invalid);
  assert.equal(calls.filter(c => c.url.includes("tenant_access_token")).length, 1);
});
