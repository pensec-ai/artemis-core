import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

// Component/integration test config for the desktop GUI. Kept separate from
// `vite.config.ts` so the production build is untouched. The only thing we
// stub is the Tauri IPC boundary: `@tauri-apps/api/core` and `/event` resolve
// to in-memory mocks (see `src/test/mocks/`), so real views + api wrappers run
// against a fake backend. Nothing else is mocked.
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@tauri-apps/api/core": fileURLToPath(
        new URL("./src/test/mocks/tauri-core.ts", import.meta.url),
      ),
      "@tauri-apps/api/event": fileURLToPath(
        new URL("./src/test/mocks/tauri-event.ts", import.meta.url),
      ),
    },
  },
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    css: false,
    clearMocks: true,
    restoreMocks: true,
  },
});
