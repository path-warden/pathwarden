import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

// The console is served under /web/admin on the proxy public ingress, and the built assets are
// embedded into the Rust binary from `dist/` by rust-embed. Build output is content-hashed under
// `dist/assets/` with `index.html` as the SPA entry.
export default defineConfig({
  base: "/web/admin/",
  plugins: [svelte()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
