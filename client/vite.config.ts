// Vite config for the client: the React plugin, and the dev proxy from /api to the local Express server.
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // In development, forward /api calls to the Express server.
    // The browser then sees one origin, so the httpOnly auth cookie works without CORS.
    // In production, a Vercel rewrite does the same job.
    proxy: {
      '/api': 'http://localhost:4000',
    },
  },
})
