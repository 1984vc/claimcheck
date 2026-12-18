import { build } from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";

await mkdir("public/assets", { recursive: true });
await copyFile("assets/icon.svg", "public/assets/icon.svg");
await build({
  entryPoints: ["src/ui/client.ts"],
  outfile: "public/assets/app.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  sourcemap: false,
  minify: true,
  logLevel: "info",
});
