import { build } from "esbuild";
import { copyFile, mkdir, rm } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import path from "node:path";

await mkdir("web/dist", { recursive: true });
await copyFile("public/assets/app.css", "web/dist/app.css");
await copyFile("assets/icon.svg", "web/dist/icon.svg");
await copyFile("web/index.html", "web/dist/index.html");

await build({
  entryPoints: ["web/src/main.ts"],
  outfile: "web/dist/app.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  sourcemap: false,
  minify: true,
  logLevel: "info",
});

const tmp = path.resolve(".web-static-export.mjs");
await build({
  entryPoints: ["scripts/export-static.ts"],
  outfile: tmp,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  logLevel: "warning",
});
try {
  await import(pathToFileURL(tmp).href + `?t=${Date.now()}`);
} finally {
  await rm(tmp, { force: true });
}
