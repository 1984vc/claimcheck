import { build } from "esbuild";
import { mkdir } from "node:fs/promises";

await mkdir("dist", { recursive: true });
await build({
  entryPoints: ["src/relay/server.ts"],
  outfile: "dist/relay.cjs",
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node22",
  external: ["pg-native", "bufferutil", "utf-8-validate"],
  sourcemap: false,
  minify: false,
  legalComments: "none",
  logLevel: "info",
});
