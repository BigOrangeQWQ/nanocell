import { defineConfig } from 'vitest/config';

const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);

export default defineConfig({
  test: {
    testTimeout: 30_000,
    pool: 'forks',
    poolOptions: {
      forks: {
        execArgv:
          nodeMajor >= 24 && !('Suspending' in WebAssembly)
            ? ['--experimental-wasm-jspi']
            : [],
      },
    },
  },
});
