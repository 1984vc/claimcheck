import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { buildMetadata, goLdflags } from "./build-info.mjs";

const out = process.argv[2] || "dist/claimcheck";
mkdirSync("dist", { recursive: true });
const meta = buildMetadata();
const ldflags = goLdflags(meta);
const result = spawnSync(
  "go",
  ["build", "-mod=vendor", "-trimpath", `-ldflags=${ldflags}`, "-o", out, "./cmd/claimcheck"],
  { stdio: "inherit", env: process.env },
);
process.exit(result.status ?? 1);
