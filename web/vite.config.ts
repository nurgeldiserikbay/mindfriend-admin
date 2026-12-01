import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// Development only: the admin API runs on its own port; production serves
// both from the single admin origin (docs 34, 37).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { '/admin/v1': 'http://localhost:3100' },
  },
  build: { sourcemap: false },
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['test/**/*.test.{ts,tsx}'],
    setupFiles: ['test/setup.ts'],
  },
});
