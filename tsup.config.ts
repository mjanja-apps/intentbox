import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    "runtime/index": "src/runtime/index.ts",
    "verify/index": "src/verify/index.ts",
    "ast/index": "src/ast/index.ts",
    "semantic/index": "src/runtime/semantic.ts",
    "otel/index": "src/runtime/otel.ts",
    "mcp/index": "src/adapters/mcp.ts",
    "ai-sdk/index": "src/adapters/ai-sdk.ts",
    "testing/index": "src/testing/index.ts",
    "cli/index": "src/cli/index.ts",
  },
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  treeshake: true,
  splitting: true,
  minify: true,
  sourcemap: true,
});
