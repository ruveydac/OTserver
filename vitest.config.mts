import { defineConfig } from 'vitest/config'
import tsconfigPaths from 'vite-tsconfig-paths'

export default defineConfig({
  plugins: [tsconfigPaths()],
  test: {
    coverage: {
      exclude: [
        'src/app/**',
        'src/collections/Users/**',
        'src/components/TopologyView/**',
        'src/environment.d.ts',
        'src/importers/types.ts',
        'src/migrations/**',
        'src/payload-types.ts',
        'src/payload.config.ts',
        'src/types/**',
      ],
      include: ['src/**/*.{ts,tsx}'],
      provider: 'v8',
      reporter: ['text', 'json-summary', 'lcov'],
      thresholds: { branches: 90, functions: 90, lines: 90, statements: 90 },
    },
    environment: 'node',
    fileParallelism: false,
    include: ['tests/int/**/*.int.spec.{ts,tsx}'],
    setupFiles: ['./vitest.setup.ts'],
    server: { deps: { inline: ['@payloadcms/ui'] } },
    // Integration tests boot Payload against a real MongoDB; the 5s default is too tight.
    hookTimeout: 60_000,
    testTimeout: 60_000,
  },
})
