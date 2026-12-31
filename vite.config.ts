import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@firm/run-ui': new URL('./node_modules/@firm/run-ui/src/index.ts', import.meta.url).pathname } },
  server: { proxy: { '/api': 'http://127.0.0.1:17174' } },
});
