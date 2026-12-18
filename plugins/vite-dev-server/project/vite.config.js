import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  // PAYMENTS_API_URL etc. come from .env (not committed), see README
  const env = loadEnv(mode, process.cwd(), '')
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': {
          target: env.PAYMENTS_API_URL,
          changeOrigin: true,
          headers: { 'X-Api-Key': env.PAYMENTS_API_KEY },
        },
      },
    },
  }
})
