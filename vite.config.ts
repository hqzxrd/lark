import fs from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const localRegistryPath = path.resolve(__dirname, "src/modules/local/registry.ts");
const enableLocalModules =
  process.env.LARK_LOCAL_MODULES === "1" && fs.existsSync(localRegistryPath);

export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "src"),
      "@modules/optional": enableLocalModules
        ? localRegistryPath
        : path.resolve(__dirname, "src/modules/registry.empty.ts"),
    },
  },
});
