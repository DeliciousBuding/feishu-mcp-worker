// Build settings for the `feishu-mcp` Worker. The Cloudflare Vite plugin 2.0
// reads the Worker definition from `cloudflare.config.ts`.
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";

export default defineConfig({
	plugins: [cloudflare()],
});
