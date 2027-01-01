import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Builds the two files the Go server embeds. Templates are compiled here, so the
// page runs under a content security policy without eval or inline code.
export default defineConfig({
  plugins: [vue()],
  define: { 'process.env.NODE_ENV': '"production"', __VUE_OPTIONS_API__: 'false', __VUE_PROD_DEVTOOLS__: 'false', __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false' },
  build: {
    outDir: process.env.OUT || '../static',
    emptyOutDir: false,
    modulePreload: false,
    rollupOptions: {
      input: 'src/main.js',
      output: { format: 'iife', entryFileNames: 'app.js' },
    },
  },
})
