import { defineConfig } from "vitest/config";

/**
 * Root Vitest configuration.
 *
 * Milestone 0 uses the default Node environment for a minimal workspace smoke
 * test. Worker/DO integration tests in Milestone 2 will add a separate
 * `@cloudflare/vitest-pool-workers` project/config.
 */
export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts", "packages/*/test/**/*.test.ts"],
    environment: "node",
  },
});
