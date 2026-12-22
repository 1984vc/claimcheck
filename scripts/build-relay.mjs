import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";

mkdirSync("dist", { recursive: true });
const result = spawnSync(
  "go",
  ["build", "-trimpath", "-ldflags=-s -w", "-o", "dist/relay", "./relay"],
  { stdio: "inherit" },
);
process.exit(result.status ?? 1);
