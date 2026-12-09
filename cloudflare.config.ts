// Cloudflare project configuration for the `feishu-mcp` Worker.
//
// Migrated from `wrangler.toml` (kept in the repo until the production cutover
// is verified). Build settings live in `vite.config.ts`; this file only carries
// the Worker definition, its bindings and its triggers.
import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
	worker: {
		name: "feishu-mcp",
		entrypoint: "./src/index.js",
		compatibilityDate: "2026-10-01",
		workersDev: false,
		previewUrls: false,
		domains: ["feishu-mcp.delicious233.com"],
		env: {
			// Legacy KV: OAuth client registrations and the pre-DO token records.
			TOKENS: bindings.kv({ id: "73e4f0dd61cc4038bb5be34f2e1876b5" }),
			// SQLite-backed Durable Object that owns the OAuth authority state.
			AUTH_STATE: bindings.durableObject({
				worker: "feishu-mcp",
				exportName: "AuthStateDO",
			}),
			// Values stay in the Worker secrets; nothing is committed here.
			FEISHU_APP_ID: bindings.secret(),
			FEISHU_APP_SECRET: bindings.secret(),
			MCP_API_KEY: bindings.secret(),
		},
		exports: {
			// Replaces the Wrangler `migrations` history (v1 new_sqlite_classes).
			AuthStateDO: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
