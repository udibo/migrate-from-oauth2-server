import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['contract/**/*.test.mjs'],
    fileParallelism: false,
    testTimeout: 30000,
    hookTimeout: 30000
  }
});
