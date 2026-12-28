import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8081',
        changeOrigin: true,
      },
      '/actuator': {
        target: 'http://localhost:8081',
        changeOrigin: true,
      },
      '/gateway': {
        target: 'https://localhost:8090',
        changeOrigin: true,
        secure: false,
      },
      '/oidc': {
        target: 'http://localhost:8082',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/oidc/, '/realms/trustrail-local'),
        headers: {
          Origin: 'http://localhost:8081',
        },
      },
    },
  },
});
