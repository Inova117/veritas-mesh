import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-OAW-Signature, X-OAW-Origin',
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; worker-src 'self' blob:; frame-src 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; object-src 'none'; base-uri 'self';",
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    headers: corsHeaders,
  },
  preview: {
    port: 4173,
    headers: corsHeaders,
  },
  worker: {
    format: 'es',
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            if (id.includes('/react/') || id.includes('/react-dom/') || id.includes('/scheduler/')) {
              return 'vendor-react';
            }
            if (id.includes('lucide-react')) {
              return 'vendor-icons';
            }
          }
          if (id.includes('/src/kernel/crypto') || id.includes('/src/kernel/proofBundle')) {
            return 'kernel-crypto';
          }
          if (
            id.includes('/src/kernel/hocon') ||
            id.includes('/src/kernel/planner') ||
            id.includes('/src/kernel/mission') ||
            id.includes('/src/kernel/security') ||
            id.includes('/src/kernel/schema')
          ) {
            return 'kernel-runtime';
          }
          if (id.includes('/src/workers/')) {
            return 'worker-engines';
          }
          return undefined;
        },
      },
    },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
