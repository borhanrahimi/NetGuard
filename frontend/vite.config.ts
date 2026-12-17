import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  build: {
    // Built into the Python package, so `netguard serve` can serve it.
    outDir: "../src/netguard/web/dist",
    emptyOutDir: true,
  },
  server: {
    // `npm run dev` talks to a running `netguard serve` for its data.
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/setupTests.ts"],
    coverage: {
      include: ["src/**/*.{ts,tsx}"],
      exclude: ["src/**/*.test.{ts,tsx}", "src/setupTests.ts", "src/main.tsx"],
      reporter: ["text", "lcov"],
    },
  },
});
