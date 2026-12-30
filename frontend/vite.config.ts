import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The Spring Boot API runs on :8080. Vite proxies /api so the browser sees one origin (no CORS).
export default defineConfig({
  plugins: [react()],
  server: {
    // Bind IPv4 explicitly: on Windows "localhost" otherwise binds only ::1 and 127.0.0.1 fails.
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8080',
      '/actuator': 'http://localhost:8080',
    },
  },
})
