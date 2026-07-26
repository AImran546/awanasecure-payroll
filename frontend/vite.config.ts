import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
  },
  optimizeDeps: {
    // node-seal ships a large WebAssembly module; pre-bundling it makes the
    // first Verify & Sign noticeably faster.
    include: ["node-seal"],
  },
  build: {
    target: "es2022",
    sourcemap: true,
  },
});
