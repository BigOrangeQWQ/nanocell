import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // DSH integration tests exercise the full shell and HTTP bridges. Cold
    // Wasmtime startup can exceed Vitest's five-second default on CI runners.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
